//! Rooms: where conversations happen.
//!
//! Each logged-in connection is also a room connection, known by its
//! account. It opens a room by signing a challenge with the room's auth key,
//! which only those who know the room key can do. For each room the server
//! keeps an MLS group it cannot open (sealed with the room key), orders its
//! commits, passes on sealed notes, and keeps one talker at a time. It knows
//! which accounts are in which room while they are connected, and keeps
//! channels' rules: an account they ban is refused and put out.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use hermod_proto::{
    AudioDown, AudioUp, ECHO_STREAM, LookupProblem, MAX_GROUP_MESSAGE, MAX_HISTORY_BATCH,
    MAX_HISTORY_ITEM, MAX_MESSAGE, MAX_MOVE_NOTE, MAX_NOTE, MAX_SEALED_WELCOME, MAX_SEEN_ITEM,
    MAX_TREE, REMOTE_PROOF_SECONDS, Reach, Retention, RoomEvent, RoomKind, RoomRequest,
    SEEN_CONTACTS_ONLY, ServerMessage, ServerRole, TREE_PART, valid_room, verify_remote_room_proof,
    verify_room_proof,
};

use hermod_proto::due::{ACTION_SKEW_SECONDS, ActionKind, Due, SignedChannelAction};
use hermod_proto::federation::{DeliveryItem, LinkFrame, federation_domain};
use hermod_proto::moderation::{Admin, ChannelState, Level};
use hermod_proto::moderation::{PacketLength, VoiceQuality};

use crate::AppState;
use crate::db::{MAX_FETCH_COMMITS, Window};
use crate::history::{self, Recording};
use crate::hub::{OutTx, Outbound};

pub type RoomConnId = u64;

/// Most rooms one connection may have open.
pub(crate) const MAX_OPEN_ROOMS: usize = 500;
/// The longest a signed roster of a channel's admins may be.
const MAX_ROSTER: usize = 16 * 1024;

/// The length of an `owner`: a SHA-256.
const OWNER_LEN: usize = 32;
/// The longest a channel's signed rules may be.
use hermod_proto::moderation::MAX_POLICY_BYTES;

/// Longest push watch name: they are random ids.
pub(crate) const MAX_WATCH: usize = 64;

/// Longest push endpoint URL.
const MAX_ENDPOINT: usize = 1024;

/// Most bytes of commits one Fetch passes on ([`MAX_FETCH_COMMITS`] at
/// most). Further behind, the device joins afresh from the GroupInfo.
const MAX_FETCH_BYTES: usize = 1 << 20;

/// After the server cuts a turn for running too long, the same connection
/// waits this long before it may take the floor again, so others get a go.
const FLOOR_COOLDOWN: Duration = Duration::from_secs(3);

/// Where a room connection's events go.
#[derive(Clone)]
pub enum Sink {
    /// To a device connected to this server.
    Device(OutTx),
    /// To a device of an account on another server, over that server's
    /// link: `link` is this server's number for the link, `conn` the
    /// other server's number for the device's connection. Audio goes on
    /// that server's voice link, `voice`.
    Link {
        link: u64,
        tx: OutTx,
        conn: u64,
        voice: crate::federation::Voice,
    },
}

/// Something a room keeps, for the servers that follow the room.
pub struct Kept {
    /// In-process identity of this forwarding lifetime. A delayed item
    /// cannot be attached to a later room with the same name.
    pub(crate) lifetime: Arc<()>,
    pub room: String,
    /// When, seconds since 1970.
    pub at: i64,
    pub item: DeliveryItem,
    /// For this server alone, which follows the room no more after it:
    /// the channel does not take its people.
    pub only: Option<String>,
}

/// Where what rooms keep goes, to be sent to the servers that follow
/// them.
pub struct Relay {
    pub tx: tokio::sync::mpsc::UnboundedSender<Kept>,
    /// The rooms with a follower.
    pub followed: Arc<parking_lot::RwLock<HashMap<String, Arc<()>>>>,
}

/// What of `event` goes to a room's followers through their delivery
/// queues, and so not to their connections directly: a follower keeps it
/// under a number of its own before its devices hear of it.
///
/// A text message is not here: its history item, which a follower keeps,
/// is not in the event, so the message's handler queues it itself.
fn kept_item(event: &RoomEvent) -> Option<(i64, DeliveryItem)> {
    Some(match event {
        RoomEvent::Removed { seq, .. } => (history::now(), DeliveryItem::Removed { seq: *seq }),
        RoomEvent::RetentionChanged { retention, .. } => (
            history::now(),
            DeliveryItem::Retention {
                retention: *retention,
            },
        ),
        RoomEvent::Closed { .. } => (history::now(), DeliveryItem::Closed),
        _ => return None,
    })
}

pub(crate) mod binding;
pub(crate) mod nomination;

struct RoomConn {
    /// The local login's registered device, never taken from a room request.
    key_device: Option<String>,
    binding: binding::Binding,
    tx: Sink,
    /// Whose it is: the account's address.
    account: String,
    /// The account's id, for what it stores.
    user_id: i64,
    /// Room id to this connection's number in it.
    rooms: HashMap<String, u32>,
    /// The auth keys rooms were opened with, for creating them.
    keys: HashMap<String, Vec<u8>>,
    /// The room this connection talks in, and its stream.
    talk: Option<(String, u32, Instant)>,
    /// How much sound its talk may send ([`Rooms::talk_limit`]), set
    /// as the talk starts.
    voice_limit: Option<Arc<crate::throttle::TalkLimit>>,
    /// How its talk's sound has passed through, for the log.
    voice_timing: VoiceTiming,
    /// When the server last cut this connection's turn for its length.
    cut_at: Option<Instant>,
    /// The account is invisible: the room's other connections are not
    /// told this one opened or left, nor given its number when they open
    /// the room ([`RoomRequest::Visibility`]).
    hidden: bool,
    /// The ratchet tree coming for this connection's next `Create` or
    /// `Commit` ([`RoomRequest::Tree`]). One at a time: a part for
    /// another room or epoch starts another.
    tree: Option<StagedTree>,
    /// The rooms this connection was given the GroupInfo of to join
    /// with, until its commit is taken: its commit is a join, which waits
    /// out a talk ([`Rooms::hold`]).
    joining: HashSet<String>,
    /// How long the account keeps history, as its device said when it
    /// opened each room ([`RoomRequest::Open`]): what it is handed when
    /// it joins is no more.
    keeps: HashMap<String, Retention>,
}

/// A joiner's commit set aside while someone talks
/// ([`Rooms::hold`]), with what it needs to be handled later.
pub(crate) struct Held {
    conn: RoomConnId,
    who: Who,
    challenge: Vec<u8>,
    request: RoomRequest,
}

/// A ratchet tree as its parts come in.
struct StagedTree {
    room: String,
    epoch: u64,
    data: Vec<u8>,
    /// Its last part came.
    whole: bool,
    /// A part was too large, or all of them were: the tree is dropped.
    /// Its `Create` or `Commit` is still taken, so a group past the cap
    /// can still take people out, and the room keeps no tree, so no one
    /// joins until a later commit's tree fits.
    too_large: bool,
}

/// Why a `Create` or `Commit` is turned away for its tree.
const NO_TREE: &str = "Something went wrong (the group's tree did not all come). Try again.";

/// Whether a connection is of an account kept out of public channels:
/// one of this server's by id, or one of another server's by address.
fn restricted(conn: &RoomConn, local: &[i64], remote: &[String]) -> bool {
    if conn.user_id > 0 {
        local.contains(&conn.user_id)
    } else {
        remote.contains(&hermod_proto::account_key(&conn.account))
    }
}

#[derive(Default)]
struct LiveRoom {
    delivery: nomination::Delivery,
    /// Held only while the current talk turn may still be relayed.
    permit: Option<crate::db::Permit>,
    next_sub: u32,
    /// Connection number in the room to connection.
    subs: BTreeMap<u32, RoomConnId>,
    /// Push watches of devices listening right now.
    watching: HashMap<RoomConnId, String>,
    /// Who holds the floor: connection, stream, and their sealed note.
    talker: Option<(RoomConnId, u32, Vec<u8>)>,
    /// For a channel with staff: each one's address, identity key and
    /// level, from its newest roster.
    admins: Vec<Admin>,
    /// The channel's Listeners by its rules, as addresses.
    listeners: Vec<String>,
    /// Those who joined with a listen-only ticket, as addresses.
    ticket_listeners: Vec<String>,
    /// The longest turn its admins set, if shorter than the server's.
    talk_limit: Option<Duration>,
    /// The highest voice quality its rules allow, if they say one.
    most_quality: Option<VoiceQuality>,
    /// How much of its history is kept: the server's setting and the
    /// conversation's together.
    retention: Retention,
    /// The turn being recorded for those who miss it, if voice is kept.
    recording: Option<Recording>,
    /// A channel moved away from this room: it is kept only to say where.
    moved: bool,
    /// The epoch of the welcome message copies members sent lately, and
    /// whose accounts sent one: one copy each per epoch. In memory only,
    /// never stored.
    welcome_from: Option<(u64, Vec<i64>)>,
    /// Who carries the room's dues ([`crate::dues`]).
    carrying: Carrying,
    /// Joiners' commits that came while someone talked, in the order
    /// they came ([`Rooms::hold`]).
    held: VecDeque<Held>,
}

/// Who is asked to carry a room's dues: one connection at a time.
#[derive(Default)]
struct Carrying {
    /// The room has dues that are not done.
    waiting: bool,
    /// The connection asked, and when.
    carrier: Option<(RoomConnId, Instant)>,
    /// The dues it was asked to carry.
    asked: HashSet<u64>,
    /// Connections asked before, so the next one asked is another.
    tried: Vec<RoomConnId>,
    /// The connections that refused each due.
    refused: HashMap<u64, HashSet<RoomConnId>>,
}

/// Live state of all room connections.
#[derive(Default)]
pub struct Rooms {
    next_conn: RoomConnId,
    next_stream: u32,
    conns: HashMap<RoomConnId, RoomConn>,
    rooms: HashMap<String, LiveRoom>,
    /// How much sound each connected account's talks may send, by the
    /// account and what the room's server allows
    /// ([`Rooms::talk_limit`]).
    talk_limits: HashMap<(String, VoiceQuality, PacketLength), Arc<crate::throttle::TalkLimit>>,
    /// Where finished recordings go to be stored.
    recorder: Option<crate::history::RecorderTx>,
    /// Where what rooms keep goes for their followers, where federation
    /// is on.
    relay: Option<Relay>,
}

fn send_to(tx: &Sink, event: &RoomEvent) {
    let _ = match tx {
        Sink::Device(tx) => tx.send(Outbound::Text(wrap(event))),
        Sink::Link { tx, conn, .. } => tx.send(Outbound::Text(link_events(vec![*conn], event))),
    };
}

/// A room event as sent to another server, for its connections `to`.
fn link_events(to: Vec<u64>, event: &RoomEvent) -> String {
    serde_json::to_string(&LinkFrame::Events {
        to,
        event: event.clone(),
    })
    .expect("a link frame is JSON")
}

/// A room event as sent: in a `ServerMessage::Room`.
fn wrap(event: &RoomEvent) -> String {
    ServerMessage::Room {
        event: event.clone(),
    }
    .to_json()
}

impl Rooms {
    /// Sends finished recordings of turns to `recorder`, to be stored.
    pub fn set_recorder(&mut self, recorder: crate::history::RecorderTx) {
        self.recorder = Some(recorder);
    }

    /// No more recordings come: the recorder stores what waits, then ends.
    pub fn drop_recorder(&mut self) {
        self.recorder = None;
    }

    /// Sends what rooms keep to `relay`, for the servers that follow
    /// them.
    pub fn set_relay(&mut self, relay: Relay) {
        self.relay = Some(relay);
    }

    /// Hands something `room` keeps to its followers' queues, if it has
    /// followers.
    fn relay(&self, room: &str, at: i64, item: DeliveryItem) {
        let Some(relay) = &self.relay else { return };
        let current = if matches!(&item, DeliveryItem::Closed) {
            relay.followed.write().remove(room)
        } else {
            relay.followed.read().get(room).cloned()
        };
        if let Some(lifetime) = current {
            let _ = relay.tx.send(Kept {
                lifetime,
                room: room.to_string(),
                at,
                item,
                only: None,
            });
        }
    }

    /// The server of `domain` follows `room` no more: its channel does
    /// not take that server's people. It is told to delete what it kept
    /// of the room, after everything queued for the room before.
    pub fn stop_following(&self, room: &str, domain: &str) {
        if let Some(relay) = &self.relay
            && let Some(lifetime) = relay.followed.read().get(room).cloned()
        {
            let _ = relay.tx.send(Kept {
                lifetime,
                room: room.to_string(),
                at: crate::history::now(),
                item: DeliveryItem::Closed,
                only: Some(domain.to_string()),
            });
        }
    }

    /// The accounts of other servers that are in `room` right now.
    pub fn remote_accounts_in(&self, room: &str) -> Vec<String> {
        let Some(live) = self.rooms.get(room) else {
            return Vec::new();
        };
        live.subs
            .values()
            .filter_map(|c| self.conns.get(c).filter(|c| c.user_id < 0))
            .map(|c| c.account.clone())
            .collect()
    }

    /// Puts every connection from another server out of `room` whose
    /// server `takes` does not hold for, telling each it was put out.
    /// Returns the domains of the servers that had someone in it.
    pub fn put_out_servers(&mut self, room: &str, takes: impl Fn(&str) -> bool) -> Vec<String> {
        let Some(live) = self.rooms.get(room) else {
            return Vec::new();
        };
        let mut domains = Vec::new();
        let out: Vec<RoomConnId> = live
            .subs
            .values()
            .copied()
            .filter(|c| {
                let Some(conn) = self.conns.get(c).filter(|c| c.user_id < 0) else {
                    return false;
                };
                match hermod_proto::split_address(&conn.account).1 {
                    Some(domain) if !takes(domain) => {
                        domains.push(domain.to_string());
                        true
                    }
                    _ => false,
                }
            })
            .collect();
        for conn in out {
            self.leave(conn, room);
            self.send(
                conn,
                &RoomEvent::Kicked {
                    room: room.to_string(),
                },
            );
        }
        domains.sort();
        domains.dedup();
        domains
    }

    /// Queues something `room` keeps for the servers that follow it:
    /// what does not go to them as an event.
    pub fn keep_for_followers(&self, room: &str, at: i64, item: DeliveryItem) {
        self.relay(room, at, item);
    }

    /// Whether a server other than this one follows `room`.
    pub fn followed(&self, room: &str) -> bool {
        self.relay
            .as_ref()
            .is_some_and(|relay| relay.followed.read().contains_key(room))
    }

    /// A stream number no turn here has now: for a turn in a room
    /// another server hosts, whose own numbers mean nothing here.
    pub fn new_stream(&mut self) -> u32 {
        self.next_stream = self.next_stream.wrapping_add(1) & !ECHO_STREAM;
        self.next_stream
    }

    /// Sends an audio frame to one device's connection.
    pub fn send_audio(&self, conn: RoomConnId, frame: &bytes::Bytes) {
        if let Some(Sink::Device(tx)) = self.conns.get(&conn).map(|c| &c.tx) {
            let _ = tx.send(Outbound::Binary(frame.clone()));
        }
    }

    pub fn connect(
        &mut self,
        tx: Sink,
        account: String,
        user_id: i64,
        key_device: Option<String>,
    ) -> RoomConnId {
        self.next_conn += 1;
        self.conns.insert(
            self.next_conn,
            RoomConn {
                key_device,
                binding: binding::Binding::default(),
                tx,
                account,
                user_id,
                rooms: HashMap::new(),
                keys: HashMap::new(),
                talk: None,
                voice_limit: None,
                voice_timing: VoiceTiming::default(),
                cut_at: None,
                hidden: false,
                tree: None,
                joining: HashSet::new(),
                keeps: HashMap::new(),
            },
        );
        self.next_conn
    }

    /// How long `conn`'s account keeps the history of `room`, as its
    /// device said when it opened the room.
    pub fn keep_of(&self, conn: RoomConnId, room: &str) -> Option<Retention> {
        self.conns.get(&conn)?.keeps.get(room).copied()
    }

    pub(crate) fn bound_user(
        &self,
        conn: RoomConnId,
    ) -> Option<(i64, Option<std::sync::Arc<hermod_proto::binding::Session>>)> {
        let c = self.conns.get(&conn)?;
        Some((c.user_id, c.binding.session()))
    }

    /// The connections in `room` of the account at `address`.
    pub fn conns_of_account_in(&self, room: &str, address: &str) -> Vec<RoomConnId> {
        let Some(live) = self.rooms.get(room) else {
            return Vec::new();
        };
        live.subs
            .values()
            .filter(|conn| {
                self.conns
                    .get(conn)
                    .is_some_and(|c| hermod_proto::same_address(&c.account, address))
            })
            .copied()
            .collect()
    }

    /// Whether a connection's account is invisible.
    pub fn hidden(&self, conn: RoomConnId) -> bool {
        self.is_hidden(conn)
    }

    /// Whether a connection is hidden from the others in its rooms.
    fn is_hidden(&self, conn: RoomConnId) -> bool {
        self.conns.get(&conn).is_some_and(|c| c.hidden)
    }

    /// The numbers of a room's connections others may be told of: all but
    /// hidden ones, and `except`.
    fn shown_subs(&self, room: &str, except: Option<u32>) -> Vec<u32> {
        self.rooms.get(room).map_or_else(Vec::new, |live| {
            live.subs
                .iter()
                .filter(|(s, c)| Some(**s) != except && !self.is_hidden(**c))
                .map(|(s, _)| *s)
                .collect()
        })
    }

    /// Hides a connection from the others in its rooms, or shows it again
    /// ([`RoomRequest::Visibility`]): each room it has open is told it
    /// left, or came back. The server still knows, as it must to pass
    /// conversations on.
    pub fn set_hidden(&mut self, conn: RoomConnId, hidden: bool) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        if c.hidden == hidden {
            return;
        }
        c.hidden = hidden;
        let rooms: Vec<(String, u32)> = c.rooms.iter().map(|(r, s)| (r.clone(), *s)).collect();
        for (room, sub) in rooms {
            let event = if hidden {
                RoomEvent::Left {
                    room: room.clone(),
                    sub,
                }
            } else {
                RoomEvent::Joined {
                    room: room.clone(),
                    sub,
                }
            };
            self.broadcast(&room, Some(conn), &event);
        }
    }

    pub fn send(&self, conn: RoomConnId, event: &RoomEvent) {
        if let Some(c) = self.conns.get(&conn) {
            send_to(&c.tx, event);
        }
    }

    /// Sends to the room's connections, but not `except`.
    fn broadcast(&self, room: &str, except: Option<RoomConnId>, event: &RoomEvent) {
        let kept = kept_item(event);
        // A stored turn reaches a follower through its queue too, with
        // its frames ([`Rooms::keep_for_followers`]).
        // That a room closed goes both ways: its devices hear at once,
        // and the queue has its follower delete what it kept.
        let queued = (kept.is_some() && !matches!(event, RoomEvent::Closed { .. }))
            || matches!(
                event,
                RoomEvent::TurnStored { .. } | RoomEvent::Message { .. }
            );
        if let Some((at, item)) = kept {
            self.relay(room, at, item);
        }
        let Some(live) = self.rooms.get(room) else {
            return;
        };
        let mut json = None;
        // One copy for each server, naming its connections.
        let mut links: Vec<(u64, &OutTx, Vec<u64>)> = Vec::new();
        for conn in live.subs.values().filter(|c| Some(**c) != except) {
            match self.conns.get(conn).map(|c| &c.tx) {
                Some(Sink::Device(tx)) => {
                    let json = json.get_or_insert_with(|| wrap(event));
                    let _ = tx.send(Outbound::Text(json.clone()));
                }
                // What a room keeps reaches a follower through its queue.
                Some(Sink::Link { .. }) if queued => {}
                Some(Sink::Link { link, tx, conn, .. }) => {
                    match links.iter_mut().find(|(l, _, _)| l == link) {
                        Some((_, _, to)) => to.push(*conn),
                        None => links.push((*link, tx, vec![*conn])),
                    }
                }
                None => {}
            }
        }
        for (_, tx, to) in links {
            let _ = tx.send(Outbound::Text(link_events(to, event)));
        }
    }

    /// How much sound a talk of `conn`'s account may send, where the
    /// room's server allows `highest` quality in packets no shorter
    /// than `shortest`. An account has one limit, from one talk to the
    /// next and for all its connections: a talk that ends and starts
    /// again, or goes on from another device, does not start with the
    /// two seconds' worth a first talk may send at once. Kept while
    /// the account has a connection.
    pub(crate) fn talk_limit(
        &mut self,
        conn: RoomConnId,
        highest: VoiceQuality,
        shortest: PacketLength,
    ) -> Option<Arc<crate::throttle::TalkLimit>> {
        let account = self.conns.get(&conn)?.account.clone();
        Some(
            self.talk_limits
                .entry((account, highest, shortest))
                .or_insert_with(|| Arc::new(crate::throttle::talk_limit(highest, shortest)))
                .clone(),
        )
    }

    pub fn disconnect(&mut self, conn: RoomConnId) {
        self.talk_end(conn, None);
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        if !self.conns.values().any(|other| other.account == c.account) {
            self.talk_limits
                .retain(|(account, _, _), _| *account != c.account);
        }
        for room in c.rooms.into_keys() {
            self.drop_sub(conn, &room, c.hidden);
        }
    }

    /// Counts `watch` as listening on `room` while `conn` has it open:
    /// for a watch set after the room was opened.
    pub fn listen(&mut self, conn: RoomConnId, room: &str, watch: Option<String>) {
        if let Some(live) = self.rooms.get_mut(room)
            && live.subs.values().any(|c| *c == conn)
        {
            match watch {
                Some(watch) => live.watching.insert(conn, watch),
                None => live.watching.remove(&conn),
            };
        }
    }

    /// Takes a connection out of a room; the others are told, unless it
    /// was `hidden`.
    fn drop_sub(&mut self, conn: RoomConnId, room: &str, hidden: bool) {
        let Some(live) = self.rooms.get_mut(room) else {
            return;
        };
        let Some(sub) = live.subs.iter().find(|(_, c)| **c == conn).map(|(s, _)| *s) else {
            return;
        };
        live.subs.remove(&sub);
        live.watching.remove(&conn);
        if live.subs.is_empty() {
            self.rooms.remove(room);
        } else if !hidden {
            self.broadcast(
                room,
                None,
                &RoomEvent::Left {
                    room: room.to_string(),
                    sub,
                },
            );
        }
    }

    /// Whose a connection is, as [`hermod_proto::address_key`] gives it.
    /// The id of the account a connection is of: negative for an
    /// account of another server.
    pub fn user_of(&self, conn: RoomConnId) -> Option<i64> {
        self.conns.get(&conn).map(|c| c.user_id)
    }

    pub fn account(&self, conn: RoomConnId) -> String {
        self.conns
            .get(&conn)
            .map(|c| c.account.clone())
            .unwrap_or_default()
    }

    /// Puts the accounts the channel's rules do not allow out of its room.
    /// Returns the push watches their connections listened with, to be
    /// deleted: a banned account is not woken about the room.
    #[must_use]
    pub fn rule_out(&mut self, room: &str, channel: &ChannelState) -> Vec<String> {
        let Some(live) = self.rooms.get(room) else {
            return Vec::new();
        };
        let rules = server_rules(channel, room);
        let out: Vec<RoomConnId> = live
            .subs
            .values()
            .copied()
            .filter(|c| {
                self.conns
                    .get(c)
                    .is_some_and(|c| rules.as_ref().is_some_and(|r| !r.allows(&c.account)))
            })
            .collect();
        let watches = out
            .iter()
            .filter_map(|c| live.watching.get(c).cloned())
            .collect();
        for conn in out {
            self.leave(conn, room);
            self.send(
                conn,
                &RoomEvent::Banned {
                    room: room.to_string(),
                    state: None,
                },
            );
        }
        watches
    }

    /// Whether the connection has the room open.
    pub fn is_open(&self, conn: RoomConnId, room: &str) -> bool {
        self.conns
            .get(&conn)
            .is_some_and(|c| c.rooms.contains_key(room))
    }

    /// Opens a room for a connection that proved it may. Returns its number
    /// in the room and the others', or `None` if it has `most` open.
    pub fn open(
        &mut self,
        conn: RoomConnId,
        room: &str,
        auth_key: Vec<u8>,
        watch: Option<String>,
        most: usize,
    ) -> Option<(u32, Vec<u32>)> {
        let c = self.conns.get(&conn)?;
        if !c.rooms.contains_key(room) && c.rooms.len() >= most {
            return None;
        }
        self.conns
            .get_mut(&conn)?
            .keys
            .insert(room.to_string(), auth_key);
        let c = self.conns.get(&conn)?;
        let hidden = c.hidden;
        if let Some(sub) = c.rooms.get(room) {
            let sub = *sub;
            return Some((sub, self.shown_subs(room, Some(sub))));
        }
        let others = self.shown_subs(room, None);
        let live = self.rooms.entry(room.to_string()).or_default();
        live.next_sub += 1;
        let sub = live.next_sub;
        live.subs.insert(sub, conn);
        if let Some(watch) = watch {
            live.watching.insert(conn, watch);
        }
        self.conns
            .get_mut(&conn)?
            .rooms
            .insert(room.to_string(), sub);
        if !hidden {
            self.broadcast(
                room,
                Some(conn),
                &RoomEvent::Joined {
                    room: room.to_string(),
                    sub,
                },
            );
        }
        Some((sub, others))
    }

    pub fn leave(&mut self, conn: RoomConnId, room: &str) {
        if self
            .conns
            .get(&conn)
            .and_then(|c| c.talk.as_ref())
            .is_some_and(|(r, _, _)| r == room)
        {
            self.talk_end(conn, None);
        }
        let hidden = self.is_hidden(conn);
        if let Some(c) = self.conns.get_mut(&conn) {
            c.rooms.remove(room);
            c.keys.remove(room);
            c.binding.forget(room);
            c.joining.remove(room);
        }
        self.drop_sub(conn, room, hidden);
    }

    /// The room is gone: everyone in it is told, and it is closed for them.
    pub fn closed(&mut self, room: &str) {
        let Some(live) = self.rooms.get(room) else {
            // Its followers hear of it though nobody has it open.
            self.relay(room, history::now(), DeliveryItem::Closed);
            return;
        };
        let conns: Vec<RoomConnId> = live.subs.values().copied().collect();
        self.broadcast(
            room,
            None,
            &RoomEvent::Closed {
                room: room.to_string(),
            },
        );
        // Everyone goes at once; nobody needs to hear who left.
        self.rooms.remove(room);
        for conn in conns {
            if let Some(c) = self.conns.get_mut(&conn) {
                c.rooms.remove(room);
                c.keys.remove(room);
                c.binding.forget(room);
                if c.talk.as_ref().is_some_and(|(r, _, _)| r == room) {
                    c.talk = None;
                }
            }
        }
    }

    /// The staff of `server`, this one, suspended the channel in `room`:
    /// everyone who has it open is told, and it is closed for them. What
    /// the room keeps stays, for when the suspension is lifted.
    pub fn suspended(&mut self, room: &str, server: &str) {
        let Some(live) = self.rooms.get(room) else {
            return;
        };
        let conns: Vec<RoomConnId> = live.subs.values().copied().collect();
        self.broadcast(
            room,
            None,
            &RoomEvent::ChannelSuspended {
                room: room.to_string(),
                server: server.to_string(),
            },
        );
        // Everyone goes at once; nobody needs to hear who left.
        self.rooms.remove(room);
        for conn in conns {
            if let Some(c) = self.conns.get_mut(&conn) {
                c.rooms.remove(room);
                c.keys.remove(room);
                c.binding.forget(room);
                if c.talk.as_ref().is_some_and(|(r, _, _)| r == room) {
                    c.talk = None;
                }
            }
        }
    }

    /// The auth key `conn` opened the room with.
    pub fn pending_key(&self, conn: RoomConnId, room: &str) -> Option<Vec<u8>> {
        self.conns.get(&conn)?.keys.get(room).cloned()
    }

    /// Takes a part of the ratchet tree a connection is sending for
    /// `room` at `epoch` ([`RoomRequest::Tree`]). A part for another room
    /// or epoch than the one coming, or after its last, starts another.
    fn tree_part(&mut self, conn: RoomConnId, room: String, epoch: u64, data: &[u8], more: bool) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let same = c
            .tree
            .as_ref()
            .is_some_and(|t| t.room == room && t.epoch == epoch && !t.whole);
        if !same {
            c.tree = Some(StagedTree {
                room,
                epoch,
                data: Vec::new(),
                whole: false,
                too_large: false,
            });
        }
        let tree = c.tree.as_mut().expect("just set");
        tree.whole = !more;
        if tree.too_large {
            return;
        }
        if data.len() > TREE_PART || tree.data.len() + data.len() > MAX_TREE {
            tree.too_large = true;
            tree.data = Vec::new();
            return;
        }
        tree.data.extend_from_slice(data);
    }

    /// The whole ratchet tree a connection sent for `room` at `epoch`,
    /// taken, or why there is none. One too large to keep is empty.
    fn take_tree(
        &mut self,
        conn: RoomConnId,
        room: &str,
        epoch: u64,
    ) -> Result<Vec<u8>, &'static str> {
        let Some(c) = self.conns.get_mut(&conn) else {
            return Err(NO_TREE);
        };
        match c.tree.take() {
            Some(t) if t.room == room && t.epoch == epoch && t.whole => Ok(t.data),
            other => {
                // A tree for another room or epoch stays for its own.
                c.tree = other;
                Err(NO_TREE)
            }
        }
    }

    /// Passes an accepted commit to the room's other connections, with
    /// what the sender's account signed to join with a ticket.
    pub fn committed(
        &self,
        conn: RoomConnId,
        room: &str,
        epoch: u64,
        commit: Vec<u8>,
        accept: Option<hermod_proto::JoinAccept>,
    ) {
        self.broadcast(
            room,
            Some(conn),
            &RoomEvent::Committed {
                room: room.to_string(),
                epoch,
                commit,
                accept,
            },
        );
    }

    pub fn post(&self, conn: RoomConnId, room: &str, to: Option<u32>, data: Vec<u8>) {
        let Some(from) = self
            .conns
            .get(&conn)
            .and_then(|c| c.rooms.get(room))
            .copied()
        else {
            return;
        };
        let event = RoomEvent::Posted {
            room: room.to_string(),
            from,
            data,
        };
        match to {
            Some(sub) => {
                if let Some(target) = self.rooms.get(room).and_then(|l| l.subs.get(&sub)) {
                    self.send(*target, &event);
                }
            }
            None => self.broadcast(room, Some(conn), &event),
        }
    }

    /// Whether a channel moved away from the room, as the database has it.
    pub fn set_moved(&mut self, room: &str, moved: bool) {
        if let Some(live) = self.rooms.get_mut(room) {
            live.moved = moved;
        }
    }

    /// Whether a channel moved away from the room, if anyone has it open.
    pub fn is_moved(&self, room: &str) -> bool {
        self.rooms.get(room).is_some_and(|l| l.moved)
    }

    /// The channel in `room` moved: the turn there ends, its admins and
    /// history setting no longer hold, and everyone in it hears `event`.
    pub fn channel_moved(&mut self, room: &str, event: &RoomEvent) {
        let talker = self
            .rooms
            .get(room)
            .and_then(|l| l.talker.as_ref())
            .map(|t| t.0);
        if let Some(talker) = talker {
            self.talk_end(talker, Some("the channel changed its key"));
        }
        let Some(live) = self.rooms.get_mut(room) else {
            return;
        };
        live.moved = true;
        live.admins = Vec::new();
        live.talk_limit = None;
        live.most_quality = None;
        live.retention = Retention::NONE;
        live.recording = None;
        self.broadcast(room, None, event);
        // What was kept of the room is gone here, and so on every server
        // that follows it.
        self.relay(room, history::now(), DeliveryItem::Moved);
    }

    /// Whether account `user_id` may add a copy of the room's welcome
    /// message sealed in `epoch`: each account one per epoch, so a single
    /// account cannot fill every place kept for copies.
    pub fn may_add_welcome(&self, room: &str, epoch: u64, user_id: i64) -> bool {
        self.rooms
            .get(room)
            .and_then(|l| l.welcome_from.as_ref())
            .is_none_or(|(e, from)| *e != epoch || !from.contains(&user_id))
    }

    /// Account `user_id` added a copy of the room's welcome message sealed
    /// in `epoch`.
    pub fn added_welcome(&mut self, room: &str, epoch: u64, user_id: i64) {
        let Some(live) = self.rooms.get_mut(room) else {
            return;
        };
        match &mut live.welcome_from {
            Some((e, from)) if *e == epoch => from.push(user_id),
            other => *other = Some((epoch, vec![user_id])),
        }
    }

    /// A channel's staff and longest turn, as the database has them.
    pub fn set_channel(&mut self, room: &str, admins: Vec<Admin>, limit: Option<Duration>) {
        if let Some(live) = self.rooms.get_mut(room) {
            live.admins = admins;
            live.talk_limit = limit;
        }
    }

    /// The highest voice quality a channel's rules allow, if they say
    /// one ([`rule_quality`]).
    pub fn set_most_quality(&mut self, room: &str, most: Option<VoiceQuality>) {
        if let Some(live) = self.rooms.get_mut(room) {
            live.most_quality = most;
        }
    }

    /// A channel's Listeners, as its rules list them: a mark of each
    /// address ([`hermod_proto::moderation::listener_mark`]).
    pub fn set_listeners(&mut self, room: &str, listeners: Vec<String>) {
        if let Some(live) = self.rooms.get_mut(room) {
            live.listeners = listeners;
        }
        self.silence_listener(room);
    }

    /// Ends the talking of whoever talks in `room` and is a Listener
    /// there now: one named a Listener while talking does not keep the
    /// floor until they let go of it.
    fn silence_listener(&mut self, room: &str) {
        let talker = self
            .rooms
            .get(room)
            .and_then(|live| live.talker.as_ref().map(|(conn, _, _)| *conn));
        if let Some(talker) = talker
            && self.listens_only(room, talker)
        {
            self.talk_end(talker, Some("you are a Listener in this channel now"));
        }
    }

    /// Those who joined a channel with a listen-only ticket, as the
    /// database has them.
    pub fn set_ticket_listeners(&mut self, room: &str, listeners: Vec<String>) {
        if let Some(live) = self.rooms.get_mut(room) {
            live.ticket_listeners = listeners;
        }
        self.silence_listener(room);
    }

    /// Whether the account whose connection is `conn` is a Listener in
    /// `room`: the channel's rules list it, or it joined with a
    /// listen-only ticket, and it is not on the channel's staff.
    pub fn listens_only(&self, room: &str, conn: RoomConnId) -> bool {
        let (Some(live), Some(c)) = (self.rooms.get(room), self.conns.get(&conn)) else {
            return false;
        };
        (live
            .listeners
            .contains(&hermod_proto::moderation::listener_mark(&c.account))
            || live
                .ticket_listeners
                .iter()
                .any(|l| hermod_proto::same_address(l, &c.account)))
            && self.level_of(room, conn).is_none()
    }

    /// The staff of a channel's room.
    pub fn admins(&self, room: &str) -> Vec<Admin> {
        self.rooms
            .get(room)
            .map(|l| l.admins.clone())
            .unwrap_or_default()
    }

    /// The level on the room's channel staff of the account whose
    /// connection is `conn`, if it is on it.
    fn level_of(&self, room: &str, conn: RoomConnId) -> Option<Level> {
        let account = &self.conns.get(&conn)?.account;
        self.rooms
            .get(room)?
            .admins
            .iter()
            .find(|a| hermod_proto::same_address(&a.address, account))
            .map(|a| a.level)
    }

    /// The level of the account at address `account` in the room, if
    /// it is on the channel's staff, connected or not.
    pub fn level_of_account(&self, room: &str, account: &str) -> Option<Level> {
        self.rooms
            .get(room)?
            .admins
            .iter()
            .find(|a| hermod_proto::same_address(&a.address, account))
            .map(|a| a.level)
    }

    /// How many connections have the room open, not counting hidden ones.
    pub fn online(&self, room: &str) -> u32 {
        self.shown_subs(room, None).len() as u32
    }

    /// The rooms that connections of the accounts kept out of public
    /// channels have open here: this server's accounts by id (`local`),
    /// other servers' by address in lower case (`remote`).
    pub fn open_rooms_of(&self, local: &[i64], remote: &[String]) -> Vec<String> {
        let mut rooms: Vec<String> = self
            .conns
            .values()
            .filter(|c| restricted(c, local, remote))
            .flat_map(|c| c.rooms.keys().cloned())
            .collect();
        rooms.sort_unstable();
        rooms.dedup();
        rooms
    }

    /// This server's accounts that have `room` open.
    pub fn users_in(&self, room: &str) -> Vec<i64> {
        let mut users: Vec<i64> = self
            .conns
            .values()
            .filter(|c| c.user_id > 0 && c.rooms.contains_key(room))
            .map(|c| c.user_id)
            .collect();
        users.sort_unstable();
        users.dedup();
        users
    }

    /// The connections of this server's accounts `users`.
    pub fn conns_of_users(&self, users: &[i64]) -> Vec<RoomConnId> {
        self.conns
            .iter()
            .filter(|(_, c)| c.user_id > 0 && users.contains(&c.user_id))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Puts the connections of the accounts kept out of public channels
    /// out of `room`, a public channel, telling each with `event`.
    /// Returns the push watches they listened with, to be deleted.
    #[must_use]
    pub fn put_out_restricted(
        &mut self,
        room: &str,
        local: &[i64],
        remote: &[String],
        event: &RoomEvent,
    ) -> Vec<String> {
        let Some(live) = self.rooms.get(room) else {
            return Vec::new();
        };
        let out: Vec<RoomConnId> = live
            .subs
            .values()
            .copied()
            .filter(|c| {
                self.conns
                    .get(c)
                    .is_some_and(|c| restricted(c, local, remote))
            })
            .collect();
        let watches = out
            .iter()
            .filter_map(|c| live.watching.get(c).cloned())
            .collect();
        for conn in out {
            self.leave(conn, room);
            self.send(conn, event);
        }
        watches
    }

    /// Puts every connection of account `user_id`, whose address is
    /// `address`, out of `room`, telling each with `event`. Returns the
    /// push watches they listened with, to be deleted.
    #[must_use]
    pub fn put_out_account(
        &mut self,
        room: &str,
        user_id: i64,
        address: &str,
        event: &RoomEvent,
    ) -> Vec<String> {
        let Some(live) = self.rooms.get(room) else {
            return Vec::new();
        };
        let out: Vec<RoomConnId> = live
            .subs
            .values()
            .copied()
            .filter(|c| {
                self.conns.get(c).is_some_and(|c| {
                    c.user_id == user_id
                        || (user_id < 0
                            && c.user_id < 0
                            && hermod_proto::same_address(&c.account, address))
                })
            })
            .collect();
        let watches = out
            .iter()
            .filter_map(|c| live.watching.get(c).cloned())
            .collect();
        for conn in out {
            self.leave(conn, room);
            self.send(conn, event);
        }
        watches
    }

    /// How much of an open room's history is kept.
    pub fn retention(&self, room: &str) -> Option<Retention> {
        Some(self.rooms.get(room)?.retention)
    }

    /// Sets how much of a room's history is kept, and tells the room if
    /// that changed. `quiet`: as a room is opened, nothing has changed.
    pub fn set_retention(&mut self, room: &str, retention: Retention, quiet: bool) {
        let Some(live) = self.rooms.get_mut(room) else {
            return;
        };
        if live.retention == retention {
            return;
        }
        if quiet {
            live.retention = retention;
            return;
        }
        live.retention = retention;
        if !retention.keeps_voice() {
            live.recording = None;
        }
        self.broadcast(
            room,
            None,
            &RoomEvent::RetentionChanged {
                room: room.to_string(),
                retention,
            },
        );
    }

    /// Whose account a connection is.
    pub fn user_id(&self, conn: RoomConnId) -> Option<i64> {
        Some(self.conns.get(&conn)?.user_id)
    }

    /// Connection `conn`'s number in the room, if it has it open.
    pub fn sub(&self, conn: RoomConnId, room: &str) -> Option<u32> {
        self.conns.get(&conn)?.rooms.get(room).copied()
    }

    /// Sends to the room's connections whose accounts are on the
    /// channel's staff at `level` or above.
    pub fn send_to_staff(&self, room: &str, level: Level, event: &RoomEvent) {
        let Some(live) = self.rooms.get(room) else {
            return;
        };
        for conn in live.subs.values() {
            if self.level_of(room, *conn) >= Some(level) {
                self.send(*conn, event);
            }
        }
    }

    pub fn broadcast_all(&self, room: &str, event: &RoomEvent) {
        self.broadcast(room, None, event);
    }

    /// The server's talk time limit, its highest voice quality or its
    /// shortest voice packets changed: every connection in every open
    /// room is told what holds there now.
    pub fn limits_changed(
        &self,
        max_talk: Duration,
        quality: VoiceQuality,
        packet_ms: PacketLength,
    ) {
        for (room, live) in &self.rooms {
            let limit = live.talk_limit.map_or(max_talk, |l| l.min(max_talk));
            let event = RoomEvent::Limits {
                room: room.clone(),
                talk_limit: limit.as_secs() as u32,
                quality,
                packet_ms,
            };
            self.broadcast(room, None, &event);
        }
    }

    pub fn broadcast_except(&self, room: &str, except: RoomConnId, event: &RoomEvent) {
        self.broadcast(room, Some(except), event);
    }

    /// Asks one connection in `room` to carry its `dues` (one at a time),
    /// unless the one asked last is still there and was asked less than
    /// [`crate::dues::CARRY`] before `now`: then it is asked only for the
    /// dues it was not asked for yet. Each due goes to it marked `carry`,
    /// but those it refused. Nobody carries the dues of their own
    /// account's end. Says whether anyone was asked.
    pub fn ask_carrier(&mut self, room: &str, dues: &[(u64, Due)], now: Instant) -> bool {
        let Some(live) = self.rooms.get_mut(room) else {
            return false;
        };
        let c = &mut live.carrying;
        c.waiting = !dues.is_empty();
        if dues.is_empty() {
            *c = Carrying::default();
            return false;
        }
        // No commit lands in someone's voice message: the dues wait for
        // the talk to end, and are asked for again then
        // ([`Rooms::waiting_for_carrier`]).
        if live.talker.is_some() {
            return false;
        }
        c.refused.retain(|id, _| dues.iter().any(|(d, _)| d == id));
        let current = c.carrier.filter(|(conn, at)| {
            live.subs.values().any(|s| s == conn)
                && now.saturating_duration_since(*at) < crate::dues::CARRY
        });
        if current.is_none()
            && let Some((conn, _)) = c.carrier.take()
        {
            c.tried.push(conn);
            c.asked.clear();
        }
        let askable = |conn: &RoomConnId| -> Vec<&(u64, Due)> {
            let account = self
                .conns
                .get(conn)
                .map(|c| hermod_proto::account_key(&c.account));
            dues.iter()
                .filter(|(id, _)| !c.refused.get(id).is_some_and(|r| r.contains(conn)))
                .filter(|(_, due)| crate::dues::subject(due).is_none_or(|s| Some(s) != account))
                .collect()
        };
        let mut pick = match current {
            // The one carrying is asked for what is new.
            Some((conn, _)) => live.subs.values().find(|s| **s == conn),
            // The one longest in the room that is not talking, so that
            // a commit does not land in someone's voice message.
            None => {
                let talking = live.talker.as_ref().map(|(conn, _, _)| *conn);
                let fresh =
                    |conn: &&RoomConnId| !c.tried.contains(conn) && !askable(conn).is_empty();
                live.subs
                    .values()
                    .filter(|conn| Some(**conn) != talking)
                    .find(fresh)
                    .or_else(|| live.subs.values().find(fresh))
            }
        };
        if pick.is_none() {
            // Everyone was asked: round again.
            let last = c.tried.last().copied();
            c.tried.clear();
            pick = live
                .subs
                .values()
                .filter(|conn| Some(**conn) != last || live.subs.len() == 1)
                .find(|conn| !askable(conn).is_empty());
        }
        let Some(&conn) = pick else {
            return false;
        };
        let asked: Vec<RoomEvent> = askable(&conn)
            .into_iter()
            .filter(|(id, _)| !c.asked.contains(id))
            .map(|(id, due)| RoomEvent::Due {
                room: room.to_string(),
                id: *id,
                carry: true,
                due: due.clone(),
            })
            .collect();
        if asked.is_empty() {
            return false;
        }
        let c = &mut live.carrying;
        c.asked.extend(asked.iter().filter_map(|e| match e {
            RoomEvent::Due { id, .. } => Some(*id),
            _ => None,
        }));
        if current.is_none() {
            c.carrier = Some((conn, now));
        }
        for event in asked {
            self.send(conn, &event);
        }
        true
    }

    /// `conn` will not carry the due `id` of `room`: another connection is
    /// asked next. Says whether every connection in the room refused it.
    pub fn due_refused(&mut self, room: &str, id: u64, conn: RoomConnId) -> bool {
        let Some(live) = self.rooms.get_mut(room) else {
            return false;
        };
        let c = &mut live.carrying;
        c.refused.entry(id).or_default().insert(conn);
        if c.carrier.is_some_and(|(carrier, _)| carrier == conn) {
            c.carrier = None;
            c.asked.clear();
            c.tried.push(conn);
        }
        let refused = &c.refused[&id];
        live.subs.values().all(|s| refused.contains(s))
    }

    /// `conn` is not asked to carry the due `id` of `room`, as the device
    /// a history hand-off is for, or the one whose hand-off opened
    /// nothing. Unlike a refusal, the due is not given up when nobody
    /// else is there: it waits for someone.
    pub fn not_asked(&mut self, room: &str, id: u64, conn: RoomConnId) {
        if let Some(live) = self.rooms.get_mut(room) {
            live.carrying.refused.entry(id).or_default().insert(conn);
        }
    }

    /// Whether `conn` is the one asked to carry the due `id` of `room`
    /// now.
    pub fn is_carrying(&self, room: &str, conn: RoomConnId, id: u64) -> bool {
        self.rooms.get(room).is_some_and(|live| {
            live.carrying.carrier.is_some_and(|(c, _)| c == conn)
                && live.carrying.asked.contains(&id)
        })
    }

    /// `conn` carried out dues of `room`: whoever is asked next for the
    /// rest, if any, starts afresh.
    pub fn carried(&mut self, room: &str, conn: RoomConnId) {
        if let Some(live) = self.rooms.get_mut(room)
            && live.carrying.carrier.is_some_and(|(c, _)| c == conn)
        {
            live.carrying.carrier = None;
            live.carrying.asked.clear();
            live.carrying.tried.clear();
        }
    }

    /// Whether anyone has `room` open.
    pub fn has_anyone(&self, room: &str) -> bool {
        self.rooms
            .get(room)
            .is_some_and(|live| !live.subs.is_empty())
    }

    /// The rooms with dues that are not done and nobody asked to carry
    /// them at `now`: the one asked left, or took too long.
    pub fn waiting_for_carrier(&self, now: Instant) -> Vec<String> {
        self.rooms
            .iter()
            .filter(|(_, live)| {
                let c = &live.carrying;
                c.waiting
                    && live.talker.is_none()
                    && c.carrier.is_none_or(|(conn, at)| {
                        !live.subs.values().any(|s| *s == conn)
                            || now.saturating_duration_since(at) >= crate::dues::CARRY
                    })
            })
            .map(|(room, _)| room.clone())
            .collect()
    }

    /// Puts every connection of the account at address `account` out
    /// of `room`, and tells each. Returns the push watches those
    /// connections listened with, to be deleted: a kicked account is
    /// not woken about the room.
    #[must_use]
    pub fn kick(&mut self, room: &str, account: &str) -> Vec<String> {
        let Some(live) = self.rooms.get(room) else {
            return Vec::new();
        };
        let out: Vec<RoomConnId> = live
            .subs
            .values()
            .copied()
            .filter(|c| {
                self.conns
                    .get(c)
                    .is_some_and(|c| hermod_proto::same_address(&c.account, account))
            })
            .collect();
        let watches = out
            .iter()
            .filter_map(|c| live.watching.get(c).cloned())
            .collect();
        for conn in out {
            self.leave(conn, room);
            self.send(
                conn,
                &RoomEvent::Kicked {
                    room: room.to_string(),
                },
            );
        }
        watches
    }

    /// `takeover`: one of the channel's staff asks, at this level, and
    /// takes the floor from whoever has it, unless they are above them.
    /// `epoch`: the room's group epoch now, stored with the recording of
    /// the turn, if voice is kept. `quality`: the voice quality the talk
    /// says it is sent at. `limits`: the highest voice quality and the
    /// shortest voice packets the server allows now. A talk above the
    /// highest quality that the server or the channel's rules allow is
    /// refused, and the talk's sound is held to what its own quality
    /// sends.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn talk_start(
        &mut self,
        conn: RoomConnId,
        room: &str,
        permit: &crate::db::Permit,
        note: Vec<u8>,
        takeover: Option<Level>,
        epoch: Option<u64>,
        owner: Option<Vec<u8>>,
        quality: VoiceQuality,
        (highest, packet_ms): (VoiceQuality, PacketLength),
    ) -> Option<HashSet<String>> {
        let c = self.conns.get(&conn)?;
        let user_id = c.user_id;
        let Some(from) = c.rooms.get(room).copied() else {
            self.send(
                conn,
                &RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                },
            );
            return None;
        };
        // The quality cap is a limit on quality, not only on data: a
        // talk above it is refused whatever its packets.
        let most = self
            .rooms
            .get(room)
            .and_then(|live| live.most_quality)
            .map_or(highest, |rules| rules.min(highest));
        if quality > most {
            self.send(
                conn,
                &RoomEvent::Error {
                    room: Some(room.to_string()),
                    request: Some("talk_start".into()),
                    message: format!(
                        "That voice quality is above the highest allowed here: {}.",
                        most.name()
                    ),
                },
            );
            return None;
        }
        if let Some((talking_in, stream, _)) = &c.talk {
            if talking_in == room {
                let event = RoomEvent::TalkGranted {
                    room: room.to_string(),
                    stream: *stream,
                };
                self.send(conn, &event);
            } else {
                self.send(
                    conn,
                    &RoomEvent::Error {
                        room: None,
                        request: None,
                        message: "You are already talking in another conversation.".into(),
                    },
                );
            }
            return None;
        }
        if c.cut_at.is_some_and(|at| at.elapsed() < FLOOR_COOLDOWN) {
            self.send(
                conn,
                &RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "You reached the talk time limit. Wait a moment before talking again."
                        .into(),
                },
            );
            return None;
        }
        if let Some(level) = takeover
            && let Some(holder) = self
                .rooms
                .get(room)
                .and_then(|l| l.talker.as_ref())
                .map(|t| t.0)
        {
            if self.level_of(room, holder).is_some_and(|l| l > level) {
                self.send(
                    conn,
                    &RoomEvent::Error {
                        room: Some(room.to_string()),
                        request: Some("talk_start".into()),
                        message: "Someone with a higher role in this channel is talking.".into(),
                    },
                );
                return None;
            }
            self.talk_end(holder, Some("channel staff interrupted you"));
        }
        let live = self.rooms.get_mut(room)?;
        if let Some((_, _, holder_note)) = &live.talker {
            let event = RoomEvent::Busy {
                room: room.to_string(),
                note: holder_note.clone(),
            };
            self.send(conn, &event);
            return None;
        }
        // Echo's streams have the top bit; rooms' never do.
        self.next_stream = self.next_stream.wrapping_add(1) & !ECHO_STREAM;
        let stream = self.next_stream;
        live.talker = Some((conn, stream, note.clone()));
        live.permit = Some(permit.clone());
        live.recording = match epoch {
            Some(epoch) if live.retention.keeps_voice() => {
                Some(Recording::new(room, user_id, owner, note.clone(), epoch))
            }
            _ => None,
        };
        let listening: HashSet<String> = live.watching.values().cloned().collect();
        let limit = self.talk_limit(conn, quality, packet_ms);
        let c = self.conns.get_mut(&conn)?;
        c.talk = Some((room.to_string(), stream, Instant::now()));
        c.voice_limit = limit;
        c.voice_timing = VoiceTiming::default();
        self.send(
            conn,
            &RoomEvent::TalkGranted {
                room: room.to_string(),
                stream,
            },
        );
        self.broadcast(
            room,
            Some(conn),
            &RoomEvent::TalkStarted {
                room: room.to_string(),
                stream,
                from,
                note,
            },
        );
        Some(listening)
    }

    /// Ends `conn`'s talk turn if it has one. With a `reason`, the server
    /// ended it, and the talker is told too.
    pub fn talk_end(&mut self, conn: RoomConnId, reason: Option<&str>) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some((room, stream, _)) = c.talk.take() else {
            return;
        };
        std::mem::take(&mut c.voice_timing).log(stream);
        if let Some(live) = self.rooms.get_mut(&room)
            && live.talker.as_ref().is_some_and(|(c, _, _)| *c == conn)
        {
            live.talker = None;
            live.permit = None;
            // Kept unless it was a stray key press; how long it lasted
            // is measured now.
            if let Some(recording) = live.recording.take().filter(Recording::worth_keeping)
                && let Some(recorder) = &self.recorder
            {
                crate::history::queue_recording(recorder, recording);
            }
        }
        let event = RoomEvent::TalkEnded {
            room: room.clone(),
            stream,
            reason: reason.map(str::to_string),
        };
        self.broadcast(&room, Some(conn), &event);
        if reason.is_some() {
            self.send(conn, &event);
        }
    }

    /// A packet of a talk's sound, read off its connection at `read`:
    /// handed on to everyone else in the room.
    pub fn audio(&mut self, conn: RoomConnId, bytes: &[u8], read: Instant) {
        let Some(permit) = self
            .conns
            .get(&conn)
            .and_then(|c| c.talk.as_ref())
            .and_then(|(room, _, _)| self.rooms.get(room))
            .and_then(|live| live.permit.clone())
        else {
            return;
        };
        if permit
            .send(|| self.relay_audio(conn, bytes, read))
            .is_none()
        {
            if let Some((room, _, _)) = self.conns.get(&conn).and_then(|c| c.talk.as_ref())
                && let Some(live) = self.rooms.get_mut(room)
            {
                live.recording = None
            }
            self.talk_end(conn, Some(PAUSED));
        }
    }

    fn relay_audio(&mut self, conn: RoomConnId, bytes: &[u8], read: Instant) {
        let Ok(up) = AudioUp::decode(bytes) else {
            return;
        };
        // Frames outside a talk turn are stragglers; dropped.
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let Some((room, stream, _)) = c.talk.as_ref() else {
            return;
        };
        // More sound than the highest quality sends, or in more
        // packets than the shortest allowed make: dropped.
        if let Some(limit) = &c.voice_limit
            && !limit.fits(up.payload.len())
        {
            if let Some(c) = self.conns.get_mut(&conn) {
                c.voice_timing.dropped += 1;
            }
            return;
        }
        let stream = *stream;
        let bytes = up.payload.len();
        let Some(live) = self.rooms.get_mut(room) else {
            return;
        };
        if let Some(recording) = &mut live.recording {
            recording.add(&up.payload);
        }
        let frame = AudioDown {
            stream,
            seq: up.seq,
            payload: up.payload,
        }
        .encode();
        let frame = bytes::Bytes::from(frame);
        // A talker's own server plays the turn to its other devices
        // itself: nothing goes back down its link.
        let from = match self.conns.get(&conn).map(|c| &c.tx) {
            Some(Sink::Link { link, .. }) => Some(*link),
            _ => None,
        };
        // One copy for each other server, however many listen there.
        let mut sent: Vec<u64> = Vec::new();
        for target in live.subs.values().filter(|c| **c != conn) {
            match self.conns.get(target).map(|c| &c.tx) {
                Some(Sink::Device(tx)) => {
                    let _ = tx.send(Outbound::Binary(frame.clone()));
                }
                Some(Sink::Link { link, voice, .. })
                    if Some(*link) != from && !sent.contains(link) =>
                {
                    sent.push(*link);
                    voice.send(frame.clone());
                }
                _ => {}
            }
        }
        if let Some(c) = self.conns.get_mut(&conn) {
            c.voice_timing.passed(read, bytes);
        }
    }

    /// Ends every talk turn in progress as if its talker had let go: the
    /// server is stopping.
    pub fn end_talks(&mut self) {
        let talking: Vec<RoomConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| c.talk.is_some())
            .map(|(id, _)| *id)
            .collect();
        for conn in talking {
            self.talk_end(conn, None);
        }
    }

    /// `conn` was given `room`'s GroupInfo to join with: its next
    /// commit there is a join.
    pub fn fetched_to_join(&mut self, conn: RoomConnId, room: &str) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.joining.insert(room.to_string());
        }
    }

    /// `conn`'s commit in `room` was taken: it is in the group.
    fn joined(&mut self, conn: RoomConnId, room: &str) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.joining.remove(room);
        }
    }

    /// Sets a joiner's commit aside while someone else talks in its
    /// room, or while others are set aside there, so that it lands after
    /// the voice message and in the order they came. Gives it back to
    /// be handled now otherwise. [`Rooms::released`] lets them through.
    fn hold(&mut self, held: Held) -> Option<Held> {
        let RoomRequest::Commit { room, .. } = &held.request else {
            return Some(held);
        };
        let joining = self
            .conns
            .get(&held.conn)
            .is_some_and(|c| c.joining.contains(room));
        let Some(live) = self.rooms.get_mut(room) else {
            return Some(held);
        };
        let talking = live
            .talker
            .as_ref()
            .is_some_and(|(talker, _, _)| *talker != held.conn);
        if joining && (talking || !live.held.is_empty()) {
            live.held.push_back(held);
            None
        } else {
            Some(held)
        }
    }

    /// The commits set aside in rooms where nobody talks now, or where
    /// the talk has gone on for the room's talk time limit
    /// (`max_talk`, or the channel's if shorter): a talk at the limit
    /// holds a join no longer than that.
    pub(crate) fn released(&mut self, max_talk: Duration) -> Vec<Vec<Held>> {
        let conns = &self.conns;
        let mut out = Vec::new();
        for live in self.rooms.values_mut().filter(|l| !l.held.is_empty()) {
            let limit = live.talk_limit.map_or(max_talk, |l| l.min(max_talk));
            let over = live.talker.as_ref().is_none_or(|(talker, _, _)| {
                conns
                    .get(talker)
                    .and_then(|c| c.talk.as_ref())
                    .is_none_or(|(_, _, started)| started.elapsed() >= limit)
            });
            if over {
                out.push(live.held.drain(..).collect());
            }
        }
        out
    }

    pub fn expire_talks(&mut self, max_talk: Duration) {
        self.stop_paused();
        let rooms = &self.rooms;
        let expired: Vec<RoomConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| {
                c.talk.as_ref().is_some_and(|(room, _, started)| {
                    let limit = rooms
                        .get(room)
                        .and_then(|l| l.talk_limit)
                        .map_or(max_talk, |l| l.min(max_talk));
                    started.elapsed() >= limit
                })
            })
            .map(|(id, _)| *id)
            .collect();
        for conn in expired {
            self.talk_end(conn, Some("talk time limit reached"));
            if let Some(c) = self.conns.get_mut(&conn) {
                c.cut_at = Some(Instant::now());
            }
        }
    }

    pub(crate) fn stop_paused(&mut self) {
        let stopped: Vec<_> = self
            .rooms
            .values_mut()
            .filter_map(|live| {
                let conn = live.talker.as_ref()?.0;
                if live.permit.as_ref()?.send(|| ()).is_some() {
                    return None;
                }
                live.recording = None;
                Some(conn)
            })
            .collect();
        for conn in stopped {
            self.talk_end(conn, Some(PAUSED));
        }
    }
}

/// One lock per room, held while a channel's admins or rules, or a
/// conversation's history setting, are read, checked and stored (or a
/// member let in by them), so two changes cannot both pass the version
/// check, and an Open cannot put back a setting read before a change. Per
/// room, so a busy channel does not hold up every other room's Open.
/// Unused locks are dropped.
#[derive(Default)]
pub(crate) struct RoomLocks {
    /// The locks by room, and the size at which unused ones are dropped.
    locks: parking_lot::Mutex<(HashMap<String, Weak<RoomLock>>, usize)>,
}

type RoomLock = tokio::sync::Mutex<()>;

impl RoomLocks {
    pub(crate) async fn lock(&self, room: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut guard = self.locks.lock();
            let (locks, prune_at) = &mut *guard;
            let lock = match locks.get(room).and_then(Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(tokio::sync::Mutex::new(()));
                    locks.insert(room.to_string(), Arc::downgrade(&lock));
                    lock
                }
            };
            // Now and then, once the map has doubled, forget unused ones.
            if locks.len() > *prune_at {
                locks.retain(|_, l| l.strong_count() > 0);
                *prune_at = (locks.len() * 2).max(64);
            }
            lock
        };
        lock.lock_owned().await
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.locks.lock().0.len()
    }
}

fn reject(state: &AppState, conn: RoomConnId, room: String, reason: &str) {
    state.rooms.lock().send(
        conn,
        &RoomEvent::Rejected {
            room,
            reason: reason.to_string(),
        },
    );
}

/// Handles one request; failures in the database are logged and reported
/// as a server error.
/// `user_id` is the connection's account, for its limits.
/// `may_admin`: the login may use the account's staff role.
pub(crate) async fn handle(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
    may_admin: bool,
    challenge: &[u8],
    request: RoomRequest,
) {
    // Asked only for what could reach another server.
    let local = reaches_out(&request) && state.db.is_local_account(user_id).await.unwrap_or(true);
    let who = Who {
        user_id,
        may_admin,
        remote: false,
        local,
    };
    answer(state, conn, who, challenge, request).await
}

/// Handles one request that another server passes on from a device of
/// one of its accounts: `conn` is this server's connection for that
/// device, `user_id` its number for the account, and `challenge` what
/// the other server gave the device to sign with.
pub(crate) async fn handle_remote(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
    challenge: &[u8],
    request: RoomRequest,
) {
    let who = Who {
        user_id,
        may_admin: false,
        remote: true,
        local: false,
    };
    answer(state, conn, who, challenge, request).await
}

async fn answer(
    state: &AppState,
    conn: RoomConnId,
    who: Who,
    challenge: &[u8],
    request: RoomRequest,
) {
    let held = Held {
        conn,
        who,
        challenge: challenge.to_vec(),
        request,
    };
    let Some(held) = state.rooms.lock().hold(held) else {
        return;
    };
    let_through(state, held).await
}

/// Handles the joiners' commits set aside in one room while someone
/// talked ([`Rooms::released`]), one after another in the order they
/// came.
pub(crate) async fn release(state: &AppState, held: Vec<Held>) {
    for held in held {
        let_through(state, held).await;
    }
}

async fn let_through(state: &AppState, held: Held) {
    let Held {
        conn,
        who,
        challenge,
        request,
    } = held;
    let change = changed_room(&request).map(str::to_string);
    if let Err(e) = handle_inner(state, conn, who, &challenge, request).await {
        tracing::error!("room request: {e:#}");
        state
            .rooms
            .lock()
            .send(conn, &turned_away(change, "server error".into()));
    }
}

/// The room whose group `request` changes, if it is a `Create` or a
/// `Commit`: the device that sent it waits for `Accepted` or `Rejected`
/// for that room, and sends nothing else for it until then.
pub(crate) fn changed_room(request: &RoomRequest) -> Option<&str> {
    match request {
        RoomRequest::Create { room, .. } | RoomRequest::Commit { room, .. } => Some(room),
        _ => None,
    }
}

/// What a device hears when its request was not handled: for a change to
/// a room's group ([`changed_room`]), `Rejected` for that room, so it
/// stops waiting and tries again; otherwise an error.
pub(crate) fn turned_away(change: Option<String>, message: String) -> RoomEvent {
    match change {
        Some(room) => RoomEvent::Rejected {
            room,
            reason: message,
        },
        None => RoomEvent::Error {
            room: None,
            request: None,
            message,
        },
    }
}

/// Tells the devices of account `user_id` about the note just left in its
/// inbox, or wakes them with a push if none is connected.
pub(crate) fn note_left(state: &AppState, user_id: i64, item: hermod_proto::InboxItem) {
    let online = !state.hub.lock().conns_of_id(user_id).is_empty();
    let msg = hermod_proto::ServerMessage::Inbox { items: vec![item] };
    state.hub.lock().send_account(user_id, None, &msg);
    if !online {
        tokio::spawn(crate::push::inbox(state.clone(), user_id));
    }
}

/// What someone is told when a note for `to` on `domain` did not go.
fn note_refused(error: &crate::federation::SendError, to: &str, domain: &str) -> String {
    use crate::federation::SendError;
    match error {
        SendError::NotAllowed(_) => format!("Your server does not talk to {domain}."),
        SendError::Refused { status: 404, .. } => format!("Could not send that to {}.", to.trim()),
        SendError::Refused { status: 429, .. } | SendError::Busy { .. } => {
            format!("Too many requests to {domain}. Try again later.")
        }
        _ => match crate::federation::lookup_problem(error) {
            LookupProblem::Refused => format!("{domain} does not talk to your server."),
            _ => format!("Could not reach {domain}. Try again later."),
        },
    }
}

/// Whose a room request is.
#[derive(Clone, Copy)]
struct Who {
    user_id: i64,
    /// The login may use the account's staff role.
    may_admin: bool,
    /// The account is on another server, which passes its requests on.
    remote: bool,
    /// The account is local to this server, and the request is one that
    /// could reach another server or a room other servers reach
    /// ([`reaches_out`]): it is refused where it would.
    local: bool,
}

/// Whether a request could reach another server, or a room that other
/// servers can reach: what an account that is local to this server is
/// checked for.
fn reaches_out(request: &RoomRequest) -> bool {
    use RoomRequest as R;
    matches!(
        request,
        R::Directory { .. }
            | R::ChannelFind { .. }
            | R::ChannelList { .. }
            | R::AskToJoin { .. }
            | R::ChannelCreate { .. }
            | R::PrivateChannelCreate { .. }
            | R::Deliver { .. }
            | R::Open { .. }
            | R::MoveChannel { .. }
    )
}

/// Said to an account that is local to this server when it asks for a
/// channel that other servers can reach.
fn local_account_refusal(domain: &str) -> String {
    format!(
        "Your account is local to {domain}, so it cannot be in a channel that other servers can reach."
    )
}

/// Someone on the staff list `admins` whose account is local to this
/// server, for a channel that other servers can reach: the list goes to
/// those servers, and such an account is named to none of them. What
/// the one who asked is told.
async fn local_on_staff(state: &AppState, admins: &[Admin]) -> anyhow::Result<Option<String>> {
    let domain = &state.config.domain;
    for admin in admins {
        let (name, at) = hermod_proto::split_address(&admin.address);
        if !hermod_proto::is_own_domain(at, domain) {
            continue;
        }
        if let Some(account) = state.db.find_user(name).await?
            && account.local
        {
            return Ok(Some(format!(
                "The account of {} is local to {domain}, so it cannot be on the staff of a channel that other servers can reach.",
                account.username
            )));
        }
    }
    Ok(None)
}

/// Said when a room has as many push watches as it may.
pub(crate) const NO_MORE_WATCHES: &str =
    "That conversation cannot take more notification subscriptions.";

/// Checks the push subscription a device asks to watch a room with:
/// that this server pushes, the subscription's size and keys, and how
/// fast the account sets watches. Returns the subscription's keys, or
/// what to tell the device.
pub(crate) fn checked_watch(
    state: &AppState,
    user_id: i64,
    watch: &str,
    endpoint: &str,
    p256dh: &str,
    auth: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let Some(push) = &state.push else {
        return Err("This server does not send push notifications.".into());
    };
    if watch.len() > MAX_WATCH || endpoint.len() > MAX_ENDPOINT {
        return Err("That notification subscription is too long.".into());
    }
    // Watches are stored without their account, so it is how fast one
    // may set them that is limited, not how many it has.
    if !state.throttle.watch(user_id) {
        return Err("Too many notification subscriptions. Try again later.".into());
    }
    push.check(endpoint, p256dh, auth)
}

/// Why a request another server passes on is not taken, if it is not.
/// Lookups, notes, history and push watches are the device's own
/// server's to answer, and a channel is made on its maker's own server.
fn not_for_remote(request: &RoomRequest) -> Option<&'static str> {
    use RoomRequest as R;
    match request {
        R::Group { .. } => Some("A bound room session is required."),
        R::Open { .. }
        | R::Leave { .. }
        | R::LeaveChannel { .. }
        | R::Visibility { .. }
        | R::Close { .. }
        | R::Fetch { .. }
        | R::Tree { .. }
        | R::Create { .. }
        | R::Commit { .. }
        | R::DueRefused { .. }
        | R::Post { .. }
        | R::Message { .. }
        | R::SetRetention { .. }
        | R::Nudge { .. }
        | R::Seen { .. }
        | R::SeenGet { .. }
        | R::Remove { .. }
        | R::TalkStart { .. }
        | R::TalkEnd
        | R::SetPolicy { .. }
        | R::SetAdmins { .. }
        | R::SetWelcome { .. }
        | R::Kick { .. }
        | R::CloseChannel { .. }
        | R::MoveChannel { .. }
        | R::CreateTicket { .. }
        | R::ListTickets { .. }
        | R::RevokeTicket { .. }
        | R::RevokeTickets { .. }
        | R::KeepGuest { .. }
        | R::ClearListener { .. }
        | R::ListChannel { .. }
        | R::UnlistChannel { .. }
        | R::AnswerJoinRequest { .. }
        | R::HistoryKey { .. }
        | R::HistoryBundle { .. }
        | R::HistoryBundleBad { .. } => None,
        R::Directory { .. }
        | R::LogEntries { .. }
        | R::LogConsistency { .. }
        | R::ChannelFind { .. }
        | R::ChannelList { .. }
        | R::AskToJoin { .. }
        | R::ChannelCreate { .. }
        | R::PrivateChannelCreate { .. }
        | R::Deliver { .. }
        | R::History { .. }
        | R::Missed { .. }
        | R::FetchTurn { .. }
        | R::Watch { .. }
        | R::Unwatch { .. } => Some("That cannot be asked of another server."),
    }
}

/// Said to a device on another server whose proof was made at a time
/// too far from this server's.
pub const WRONG_CLOCK: &str = "The clock on your device, or on one of the two servers, is more than 2 minutes off, so the conversation did not open.";

/// Whether `proof` opens `room` for the account of `conn`, a device on
/// another server: made for this server, for that account, just now,
/// and not seen before.
#[allow(clippy::too_many_arguments)]
fn remote_proof(
    state: &AppState,
    conn: RoomConnId,
    challenge: &[u8],
    room: &str,
    hub: Option<&str>,
    at: Option<u64>,
    auth_key: &[u8],
    proof: &[u8],
) -> bool {
    let (Some(hub), Some(at), Some(federation)) = (hub, at, &state.federation) else {
        return false;
    };
    let now = u64::try_from(history::now()).unwrap_or(0);
    let account = state.rooms.lock().account(conn);
    hermod_proto::same_domain(hub, &state.config.domain)
        && at.abs_diff(now) <= REMOTE_PROOF_SECONDS
        && verify_remote_room_proof(auth_key, challenge, room, hub, &account, at, proof)
        && federation.fresh_proof(proof, at)
}

impl Who {
    /// The account's role on the server's staff, as this login may use it.
    async fn role(self, state: &AppState) -> anyhow::Result<Option<ServerRole>> {
        if !self.may_admin {
            return Ok(None);
        }
        Ok(state
            .db
            .account_by_id(self.user_id)
            .await?
            .and_then(|a| a.role))
    }

    /// Who makes a channel, held to the owners' rules for one with role
    /// `role`.
    fn maker(self, state: &AppState, role: Option<ServerRole>) -> crate::db::Maker {
        crate::db::Maker {
            user_id: self.user_id,
            per_account: state.settings().channels.per_account,
            private_per_account: state.settings().channels.private_per_account,
            staff: role.is_some(),
        }
    }
}

const PAUSED: &str = "Sending is paused until the room's devices finish updating its keys.";

// `return Ok(send(..))` reads best here: reply, then stop.
#[allow(clippy::unit_arg)]
async fn handle_inner(
    state: &AppState,
    conn: RoomConnId,
    who: Who,
    challenge: &[u8],
    request: RoomRequest,
) -> anyhow::Result<()> {
    let user_id = who.user_id;
    let by = Signer {
        conn,
        challenge,
        remote: who.remote,
    };
    let db = &state.db;
    let send = |event: RoomEvent| state.rooms.lock().send(conn, &event);
    let open = |room: &str| state.rooms.lock().is_open(conn, room);
    let session = || {
        state
            .rooms
            .lock()
            .conns
            .get(&conn)
            .and_then(|c| c.binding.session())
    };
    let paused = |room: &str, request: &str| {
        send(RoomEvent::Error {
            room: Some(room.into()),
            request: Some(request.into()),
            message: PAUSED.into(),
        })
    };
    // A room a channel moved away from only says where it went, to
    // those who have it open: anyone else gets what a request for a
    // room that is not open gets, and does not learn from it that the
    // room is one a channel left.
    if let Some((room, group)) = refused_if_moved(&request)
        && open(room)
        && state.rooms.lock().is_moved(room)
    {
        let reason = "The channel moved. Open it again.";
        if group {
            reject(state, conn, room.to_string(), reason);
        } else {
            send(RoomEvent::Error {
                room: None,
                request: None,
                message: reason.into(),
            });
        }
        return Ok(());
    }
    if who.remote
        && let Some(message) = not_for_remote(&request)
    {
        return Ok(send(RoomEvent::Error {
            room: None,
            request: None,
            message: message.into(),
        }));
    }
    match request {
        RoomRequest::Group { action } => {
            match binding::control(state, conn, user_id, *action).await? {
                Some(answer) => send(RoomEvent::Group {
                    answer: Box::new(answer),
                }),
                None => send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That request needs a current device, channel and account.".into(),
                }),
            }
        }
        RoomRequest::Directory {
            name,
            fresh,
            log_size,
        } => {
            let (name, domain) = match state.config.place(&name) {
                Ok(placed) => placed,
                Err(message) => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message,
                    }));
                }
            };
            let unknown = |name: String, problem| RoomEvent::DirectoryEntry {
                name,
                identity: None,
                devices: Vec::new(),
                device_list: None,
                profile: None,
                bot: false,
                closed: None,
                server_keys: Vec::new(),
                log: None,
                problem,
            };
            if let Some(domain) = domain {
                // The other server may take its time: the connection goes
                // on with its other requests meanwhile.
                let state = state.clone();
                tokio::spawn(async move {
                    let address = format!("{name}@{domain}");
                    let found = match (&state.federation, federation_domain(&domain)) {
                        _ if who.local => Err(LookupProblem::LocalAccount),
                        (None, _) => Err(LookupProblem::NotFederating),
                        (Some(_), Err(_)) => Err(LookupProblem::Unreachable),
                        (Some(federation), Ok(domain)) => {
                            federation
                                .lookup_since(&name, &domain, fresh, log_size)
                                .await
                        }
                    };
                    // A closure, and a key log's head, come with the keys
                    // they are checked against.
                    let server_keys = match (&found, &state.federation) {
                        (Ok(entry), Some(federation))
                            if entry.closed.is_some() || entry.log.is_some() =>
                        {
                            federation.published_keys(&domain).await
                        }
                        _ => Vec::new(),
                    };
                    let event = match found {
                        // The name as the account spells it, with its
                        // server: a bare name is one on this server.
                        Ok(entry) => RoomEvent::DirectoryEntry {
                            name: format!("{}@{domain}", entry.name),
                            identity: entry.identity,
                            devices: entry.devices,
                            device_list: entry.device_list,
                            profile: entry.profile,
                            bot: entry.bot,
                            closed: entry.closed,
                            server_keys,
                            log: entry.log,
                            problem: None,
                        },
                        Err(problem) => unknown(address, Some(problem)),
                    };
                    state.rooms.lock().send(conn, &event);
                });
                return Ok(());
            }
            let event = match db.directory(&name).await? {
                Some(entry) => {
                    // That the keys and list are logged: an account's
                    // devices find what the server shows others of it.
                    let log = state
                        .key_log
                        .proof(
                            &entry.name,
                            &entry.identity,
                            entry.device_list.as_ref(),
                            log_size,
                            false,
                        )
                        .await?
                        .map(Box::new);
                    RoomEvent::DirectoryEntry {
                        name: entry.name,
                        identity: Some(entry.identity),
                        devices: entry.devices,
                        device_list: entry.device_list,
                        profile: entry.profile,
                        bot: entry.bot,
                        closed: None,
                        server_keys: Vec::new(),
                        log,
                        problem: None,
                    }
                }
                // Closed by this server's staff: no keys, and the closure
                // it signed, for members anywhere to take its devices out.
                None => {
                    let name = name.trim().to_string();
                    let address = hermod_proto::address_key(&name, &state.config.domain);
                    match db.closure(&address).await? {
                        Some(closure) => RoomEvent::DirectoryEntry {
                            name,
                            identity: None,
                            devices: Vec::new(),
                            device_list: None,
                            profile: None,
                            bot: false,
                            closed: Some(closure),
                            server_keys: crate::federation::keys::published(db, history::now())
                                .await?,
                            log: None,
                            problem: None,
                        },
                        None => unknown(name, None),
                    }
                }
            };
            send(event);
        }
        RoomRequest::LogEntries { from, frontier } => {
            let (head, entries, frontier) = state.key_log.entries(from, frontier).await?;
            send(RoomEvent::LogEntries {
                head,
                from,
                entries,
                frontier,
            });
        }
        RoomRequest::LogConsistency { domain, sizes } => {
            if sizes.len() > 2 {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: Some("log_consistency".into()),
                    message: "Something went wrong (ask about two sizes at most). Try again."
                        .into(),
                }));
            }
            let event = if hermod_proto::same_domain(&domain, &state.config.domain) {
                let (head, proofs) = state.key_log.consistency(&sizes).await?;
                RoomEvent::LogConsistency {
                    domain,
                    sizes,
                    head: Some(head),
                    proofs,
                    problem: None,
                }
            } else {
                // Another server's log: asked through federation, which
                // may take its time.
                let state = state.clone();
                tokio::spawn(async move {
                    let answer = match (&state.federation, federation_domain(&domain)) {
                        _ if who.local => Err(LookupProblem::LocalAccount),
                        (None, _) => Err(LookupProblem::NotFederating),
                        (Some(_), Err(_)) => Err(LookupProblem::Unreachable),
                        (Some(federation), Ok(domain)) => federation.key_log(&domain, &sizes).await,
                    };
                    let event = match answer {
                        Ok(answer) => RoomEvent::LogConsistency {
                            domain,
                            sizes,
                            head: Some(answer.head),
                            proofs: answer.proofs,
                            problem: None,
                        },
                        Err(problem) => RoomEvent::LogConsistency {
                            domain,
                            sizes,
                            head: None,
                            proofs: Vec::new(),
                            problem: Some(problem),
                        },
                    };
                    state.rooms.lock().send(conn, &event);
                });
                return Ok(());
            };
            send(event);
        }
        RoomRequest::ChannelFind { name, reach } => {
            let query = name.clone();
            // A sign typed in front of the name says which is meant.
            let (name, domain, reach) = match state
                .config
                .place_channel_reach(&name)
                .map(|(name, domain, typed)| (name, domain, typed.or(reach)))
            {
                Ok(placed) => placed,
                Err(message) => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message,
                    }));
                }
            };
            if let Some(domain) = domain {
                let state = state.clone();
                tokio::spawn(async move {
                    let found = match (&state.federation, federation_domain(&domain)) {
                        _ if who.local => Err(LookupProblem::LocalAccount),
                        (None, _) => Err(LookupProblem::NotFederating),
                        (Some(_), Err(_)) => Err(LookupProblem::Unreachable),
                        (Some(federation), Ok(domain)) => {
                            federation.lookup_channel(&name, &domain).await
                        }
                    };
                    let (name, invite_only, problem) = match found {
                        Ok(Some((name, invite_only))) => (
                            Some(hermod_proto::channel_address(&name, &domain)),
                            invite_only,
                            None,
                        ),
                        Ok(None) => (None, false, None),
                        Err(problem) => (None, false, Some(problem)),
                    };
                    state.rooms.lock().send(
                        conn,
                        &RoomEvent::Channel {
                            query,
                            name,
                            created: false,
                            invite_only,
                            local: false,
                            problem,
                        },
                    );
                });
                return Ok(());
            }
            // A public channel, or an invite-only one on the public list:
            // of the reach asked for, if one was.
            let (name, invite_only, local) =
                match db.find_channel(&name, &state.config.domain, reach).await? {
                    Some((name, found)) => (Some(name), false, found == Reach::Local),
                    None => match db.listed_room(&name, &state.config.domain).await? {
                        Some((room, name)) if !db.channel_suspended(&room).await? => {
                            let local = db.channel_is_local(&room).await?;
                            if reach.is_some_and(|asked| asked != crate::db::reach_of(local)) {
                                (None, false, false)
                            } else {
                                (Some(name), true, local)
                            }
                        }
                        _ => (None, false, false),
                    },
                };
            send(RoomEvent::Channel {
                query,
                name,
                created: false,
                invite_only,
                local,
                problem: None,
            });
        }
        RoomRequest::ChannelList { domain } => {
            let domain = domain
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty() && !hermod_proto::same_domain(d, &state.config.domain));
            let Some(domain) = domain else {
                let (channels, more) = public_list_for(state, None).await?;
                return Ok(send(RoomEvent::ChannelList {
                    domain: None,
                    channels,
                    more,
                    problem: None,
                }));
            };
            let state = state.clone();
            tokio::spawn(async move {
                let listed = match (&state.federation, federation_domain(&domain)) {
                    _ if who.local => Err(LookupProblem::LocalAccount),
                    (None, _) => Err(LookupProblem::NotFederating),
                    (Some(_), Err(_)) => Err(LookupProblem::Unreachable),
                    (Some(federation), Ok(domain)) => federation.list_channels(&domain).await,
                };
                let (channels, more, problem) = match listed {
                    Ok((channels, more)) => (channels, more, None),
                    Err(problem) => (Vec::new(), false, Some(problem)),
                };
                state.rooms.lock().send(
                    conn,
                    &RoomEvent::ChannelList {
                        domain: Some(domain),
                        channels,
                        more,
                        problem,
                    },
                );
            });
        }
        RoomRequest::ListChannel {
            room,
            name,
            description,
            signature,
        } => {
            let err = |message: String| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("list_channel".into()),
                message,
            };
            // The public list is this server's, as public channels are.
            if who.remote {
                return Ok(send(err(format!(
                    "Only an account of {} can put a channel on its public list.",
                    state.config.domain
                ))));
            }
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(err(LIST_NOT_HERE.into())));
            }
            let description = description
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty());
            if description.as_ref().is_some_and(|d| {
                d.chars().count() > hermod_proto::MAX_CHANNEL_DESCRIPTION
                    || d.chars().any(char::is_control)
            }) {
                return Ok(send(err(format!(
                    "A description has at most {} characters, on one line.",
                    hermod_proto::MAX_CHANNEL_DESCRIPTION
                ))));
            }
            let action = hermod_proto::list_channel_action(
                &name,
                description.as_deref().unwrap_or_default(),
            );
            if signer_level(state, by, &room, &action, &signature) < Some(Level::Owner) {
                return Ok(send(err(
                    "Only the channel's Owners can put it on the public list.".into(),
                )));
            }
            if db.is_restricted(user_id).await? {
                return Ok(send(err(crate::actions::restricted_words(
                    &state.config.domain,
                ))));
            }
            // Whoever may make public channels here may list one.
            let role = who.role(state).await?;
            let makers = state.settings().channels.public;
            if !makers.allow(role) {
                return Ok(send(err(match makers {
                    hermod_proto::ChannelMakers::Nobody => {
                        "Nobody can put a channel on this server's public list.".into()
                    }
                    hermod_proto::ChannelMakers::Admins => {
                        "Only the server's Admins and Owners can put a channel on this server's public list.".into()
                    }
                    _ => "Only server staff can put a channel on this server's public list.".into(),
                })));
            }
            let name = match state.config.local_channel(&name) {
                Ok(name) => name,
                Err(message) => return Ok(send(err(message))),
            };
            let listed = db
                .list_channel(&room, &name, &state.config.domain, description.as_deref())
                .await?;
            match listed {
                Ok(listing) => state.rooms.lock().broadcast_all(
                    &room,
                    &RoomEvent::ChannelListed {
                        room: room.clone(),
                        listing: Some(listing),
                    },
                ),
                Err(message) => send(err(message)),
            }
        }
        RoomRequest::UnlistChannel { room, signature } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("unlist_channel".into()),
                message: message.into(),
            };
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(err(LIST_NOT_HERE)));
            }
            let action = hermod_proto::UNLIST_CHANNEL_ACTION;
            if signer_level(state, by, &room, action, &signature) < Some(Level::Owner) {
                return Ok(send(err(
                    "Only the channel's Owners can take it off the public list.",
                )));
            }
            db.unlist_channel(&room).await?;
            state.rooms.lock().broadcast_all(
                &room,
                &RoomEvent::ChannelListed {
                    room: room.clone(),
                    listing: None,
                },
            );
            tell_admins_of_requests(state, &room).await?;
        }
        RoomRequest::AskToJoin { name, token } => {
            let query = name.clone();
            let asked = move |result, problem| RoomEvent::Asked {
                name: query.clone(),
                result,
                problem,
            };
            let (name, domain) = match state.config.place_channel(&name) {
                Ok(placed) => placed,
                Err(message) => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: Some("ask_to_join".into()),
                        message,
                    }));
                }
            };
            // Asking is held to the limits on leaving notes, as a contact
            // request is: so many for one channel, so many in all.
            let limited = match &domain {
                Some(domain) => format!("#{name}@{domain}"),
                None => format!("#{name}"),
            };
            if !state.throttle.deliver(user_id, &limited) {
                return Ok(send(asked(Some(hermod_proto::AskResult::TooMany), None)));
            }
            let Some(asker) = db.account_by_id(user_id).await? else {
                return Ok(());
            };
            let from = format!("{}@{}", asker.username, state.config.domain);
            let Some(domain) = domain else {
                // An account that is local to this server asks to join
                // no channel that other servers can reach, here as
                // elsewhere: the request, with its address, goes to the
                // channel's admins, who may be on another server.
                if who.local
                    && let Some((room, _)) = db.listed_room(&name, &state.config.domain).await?
                    && !db.room_is_local(&room).await?
                {
                    return Ok(send(asked(None, Some(LookupProblem::LocalAccount))));
                }
                let result = ask_here(state, &from, Some(user_id), None, &name, &token).await?;
                return Ok(send(asked(Some(result), None)));
            };
            let state = state.clone();
            tokio::spawn(async move {
                let answer = match (&state.federation, federation_domain(&domain)) {
                    _ if who.local => Err(LookupProblem::LocalAccount),
                    (None, _) => Err(LookupProblem::NotFederating),
                    (Some(_), Err(_)) => Err(LookupProblem::Unreachable),
                    (Some(federation), Ok(domain)) => {
                        federation.ask_to_join(&from, &name, &domain, token).await
                    }
                };
                let event = match answer {
                    Ok(result) => asked(Some(result), None),
                    Err(problem) => asked(None, Some(problem)),
                };
                state.rooms.lock().send(conn, &event);
            });
        }
        RoomRequest::AnswerJoinRequest {
            room,
            who: asker,
            signature,
        } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("answer_join_request".into()),
                message: message.into(),
            };
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(err(LIST_NOT_HERE)));
            }
            let action = hermod_proto::join_request_action(&asker);
            if signer_level(state, by, &room, &action, &signature) < Some(Level::Admin) {
                return Ok(send(err(
                    "Only the channel's Admins and Owners can answer requests to join.",
                )));
            }
            // One that another admin dealt with first is no error: every
            // admin in the room is told how the list stands now.
            db.answer_join_request(&room, &asker, history::now())
                .await?;
            tell_admins_of_requests(state, &room).await?;
        }
        RoomRequest::ChannelCreate {
            name,
            roster,
            rules,
            federated,
        } => {
            if db.is_restricted(user_id).await? {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: crate::actions::restricted_words(&state.config.domain),
                }));
            }
            let query = name.clone();
            // New channels live on this server only. A sign typed in
            // front of the name says otherwise, as `federated` does.
            let (name, reach) = match state.config.place_channel_reach(&name) {
                Ok((_, Some(domain), _)) => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message: format!("{} is on another server ({domain}).", query.trim()),
                    }));
                }
                Ok((name, None, typed)) => (name, typed.unwrap_or(crate::db::reach_of(!federated))),
                Err(message) => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message,
                    }));
                }
            };
            let name = match crate::db::check_channel_name(&name) {
                Ok(name) => name,
                Err(message) => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message,
                    }));
                }
            };
            if reach == Reach::Federated && state.federation.is_none() {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: NO_OTHER_SERVERS.into(),
                }));
            }
            if reach == Reach::Federated && who.local {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: local_account_refusal(&state.config.domain),
                }));
            }
            // The same lock as Open, so nobody opens the room under what
            // was there before while the channel takes it.
            let room = hermod_proto::channel_room_id(&name, &state.config.domain, reach);
            // Its first roster of admins: for this room, signed by the
            // creator, who is on it.
            let first = match roster {
                None if rules.is_some() => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message: "Channel rules must be signed by an Owner or Admin.".into(),
                    }));
                }
                None => None,
                Some(roster) => {
                    match first_state(&room, roster, rules, false, &state.config.domain, reach) {
                        Some(first) => Some(first),
                        None => {
                            return Ok(send(RoomEvent::Error {
                                room: None,
                                request: None,
                                message: "Those are not this channel's first staff list or rules."
                                    .into(),
                            }));
                        }
                    }
                }
            };
            if reach == Reach::Federated
                && let Some(admins) = first.as_ref().and_then(|f| f.admins(None))
                && let Some(message) = local_on_staff(state, &admins.roster.admins).await?
            {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message,
                }));
            }
            let role = who.role(state).await?;
            if !state.settings().channels.public.allow(role) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: makers_refusal(state.settings().channels.public, "public"),
                }));
            }
            let _writing = state.room_locks.lock(&room).await;
            match db
                .create_channel(
                    &name,
                    &state.config.domain,
                    first.as_ref(),
                    Some(who.maker(state, role)),
                    reach,
                )
                .await?
            {
                Ok(Some(made)) => {
                    // Retire the former name after an ordinary public
                    // rename. It can never refer to an invite-only room.
                    if made.took_over {
                        state.rooms.lock().closed(&room);
                    }
                    if reach == Reach::Local {
                        shut_to_other_servers(state, &room).await?;
                    }
                    send(RoomEvent::Channel {
                        query,
                        name: Some(made.name),
                        created: true,
                        invite_only: false,
                        local: reach == Reach::Local,
                        problem: None,
                    })
                }
                // The name is taken: by a public channel, which the maker
                // can join, or by an invite-only channel on the public
                // list, which says so.
                Ok(None) => {
                    let listed = db.listed_room(&name, &state.config.domain).await?;
                    send(RoomEvent::Channel {
                        query,
                        invite_only: listed.is_some(),
                        name: listed.map(|(_, name)| name),
                        created: false,
                        local: false,
                        problem: None,
                    })
                }
                Err(message) => send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message,
                }),
            }
        }
        RoomRequest::PrivateChannelCreate {
            room,
            auth_key,
            roster,
            rules,
            federated,
        } => {
            let reach = crate::db::reach_of(!federated);
            if federated && state.federation.is_none() {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: NO_OTHER_SERVERS.into(),
                }));
            }
            if federated && who.local {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: local_account_refusal(&state.config.domain),
                }));
            }
            let Some(first) = first_state(&room, roster, rules, true, &state.config.domain, reach)
            else {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Those are not this channel's first staff list or rules.".into(),
                }));
            };
            if federated
                && let Some(admins) = first.admins(None)
                && let Some(message) = local_on_staff(state, &admins.roster.admins).await?
            {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message,
                }));
            }
            if !RoomKind::Private.matches(&auth_key, &room) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Invalid conversation ID.".into(),
                }));
            }
            let role = who.role(state).await?;
            if !state.settings().channels.private.allow(role) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: makers_refusal(state.settings().channels.private, "invite-only"),
                }));
            }
            // Only a room nobody uses yet: otherwise anyone who knew a
            // contact conversation's id could make it a channel they rule.
            let _writing = state.room_locks.lock(&room).await;
            match db
                .create_private_channel(
                    &state.config.domain,
                    &auth_key,
                    &first,
                    who.maker(state, role),
                    reach,
                )
                .await?
            {
                Ok(true) => {
                    // Whoever makes a channel is its first member, and
                    // opens it without a join ticket.
                    db.note_member(&room, user_id).await?;
                    if reach == Reach::Local {
                        shut_to_other_servers(state, &room).await?;
                    }
                    send(RoomEvent::PrivateChannel { room })
                }
                Ok(false) => send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That conversation already exists.".into(),
                }),
                Err(message) => send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message,
                }),
            }
        }
        RoomRequest::SetWelcome {
            room,
            epoch,
            data,
            admin,
        } => {
            if !open(&room) {
                return Ok(send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("set_welcome".into()),
                    message: "Open the conversation first.".into(),
                }));
            }
            if data.len() > MAX_SEALED_WELCOME {
                return Ok(send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("set_welcome".into()),
                    message: "That welcome message is too long.".into(),
                }));
            }
            if !state.throttle.edit(user_id) {
                return Ok(send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("set_welcome".into()),
                    message: "Too many welcome message changes. Wait a minute.".into(),
                }));
            }
            let _writing = state.room_locks.lock(&room).await;
            let Some((_, channel)) = db.channel_by_room(&room).await? else {
                return Ok(send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("set_welcome".into()),
                    message: "Only channels have a welcome message.".into(),
                }));
            };
            // The admins' signed rules pin the message by its hash; with
            // none pinned there is nothing to keep, whoever sends it.
            let pinned = channel
                .as_ref()
                .and_then(|c| server_rules(c, &room))
                .and_then(|p| p.welcome);
            if pinned.is_none() {
                return Ok(send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("set_welcome".into()),
                    message: "This channel's rules have no welcome message.".into(),
                }));
            }
            if db.room(&room).await?.map(|(_, e, _)| e) != Some(epoch) {
                return Ok(send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("set_welcome".into()),
                    message: "This conversation changed while you were sending. Try again.".into(),
                }));
            }
            // Members seal the message again for each new epoch, as the
            // group changes. The server cannot read a copy to check it
            // against the pinned hash, so it does not keep only the first:
            // anyone who can open the channel could send a wrong one first,
            // and the real one would never be kept. It keeps a few, one per
            // account, and devices take the one that matches. An admin's
            // signed copy is a new message and replaces them all.
            // Setting it is for the channel's admins and owners.
            let by_admin = admin.is_some_and(|sig| {
                signer_level(state, by, &room, "welcome", &sig) >= Some(Level::Admin)
            });
            if !by_admin && !state.rooms.lock().may_add_welcome(&room, epoch, user_id) {
                // This account sent one for this epoch already.
                return Ok(());
            }
            let Some(permit) = db
                .send_permit(&room, user_id, session().as_deref(), Some(epoch))
                .await?
            else {
                return Ok(paused(&room, "set_welcome"));
            };
            if !db.add_welcome(&room, epoch, &data, by_admin).await? {
                // As many as are kept, or the same again: usual, and
                // nothing to say.
                return Ok(());
            }
            if !by_admin {
                state.rooms.lock().added_welcome(&room, epoch, user_id);
            }
            let rooms = state.rooms.lock();
            let _ = permit.send(|| {
                rooms.broadcast_all(
                    &room,
                    &RoomEvent::Welcome {
                        room: room.clone(),
                        epoch,
                        data,
                    },
                )
            });
        }
        RoomRequest::Deliver { to, data } => {
            // Every inbox note is padded to one size, so that its size
            // says nothing of what it is: one that is not, no app made.
            if data.len() != MAX_NOTE {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That note is not the size every note is. Update the app.".into(),
                });
                return Ok(());
            }
            let error = |message: String| RoomEvent::Error {
                room: None,
                request: None,
                message,
            };
            let (name, domain) = match state.config.place(&to) {
                Ok(placed) => placed,
                Err(message) => return Ok(send(error(message))),
            };
            // Anyone may leave a note for anyone, so how fast is limited,
            // for each recipient and in all (in memory, nothing stored).
            let limited = match &domain {
                Some(domain) => format!("{name}@{domain}"),
                None => name.clone(),
            };
            if !state.throttle.deliver(user_id, &limited) {
                return Ok(send(error(format!(
                    "Too many requests to {}. Wait a minute.",
                    to.trim()
                ))));
            }
            let Some(sender) = db.account_by_id(user_id).await? else {
                return Ok(());
            };
            let from = format!("{}@{}", sender.username, state.config.domain);
            if let Some(domain) = domain {
                // An account that is local to this server leaves no note
                // at another.
                if who.local {
                    return Ok(send(error(format!(
                        "Your account is local to {}, so it cannot reach {name}@{domain}.",
                        state.config.domain
                    ))));
                }
                let (Some(federation), Ok(domain)) =
                    (state.federation.clone(), federation_domain(&domain))
                else {
                    return Ok(send(error(format!(
                        "Your server does not talk to {domain}."
                    ))));
                };
                // An account the operator cut off: nothing from it is
                // taken, and nothing goes to it either. Said plainly,
                // since it is this server's own doing.
                if federation.blocks_account(&format!("{name}@{domain}")) {
                    return Ok(send(error(format!(
                        "Your server does not talk to {}.",
                        to.trim()
                    ))));
                }
                // The other server may take its time: the connection goes
                // on with its other requests meanwhile.
                let state = state.clone();
                tokio::spawn(async move {
                    let event = match federation.leave_note(&from, &name, &domain, data).await {
                        Ok(()) => RoomEvent::Delivered { to },
                        Err(e) => {
                            tracing::debug!(peer = domain, "leaving a note: {e}");
                            error(note_refused(&e, &to, &domain))
                        }
                    };
                    state.rooms.lock().send(conn, &event);
                });
                return Ok(());
            }
            let Some(owner) = db.inbox_owner(&name).await? else {
                return Ok(send(error(format!(
                    "Could not send that to {}.",
                    to.trim()
                ))));
            };
            // Dropped, and answered like one that was left: whoever is
            // blocked is not told.
            let from = hermod_proto::address_key(&sender.username, &state.config.domain);
            if db.blocks(owner, &from).await? {
                return Ok(send(RoomEvent::Delivered { to }));
            }
            match db.deliver_to(owner, &data, None).await? {
                Some(item) => {
                    send(RoomEvent::Delivered { to });
                    note_left(state, owner, item);
                }
                None => send(error(format!("Could not send that to {}.", to.trim()))),
            }
        }
        RoomRequest::Open {
            room,
            hub,
            at,
            auth_key,
            proof,
            watch,
            accept,
            keep,
        } => {
            // Push watches stay with a device's own server.
            let watch = watch.filter(|_| !who.remote);
            if !valid_room(&room) {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Invalid conversation ID.".into(),
                });
                return Ok(());
            }
            if watch.as_ref().is_some_and(|w| w.len() > MAX_WATCH) {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That notification subscription is too long.".into(),
                });
                return Ok(());
            }
            // Said as it is: a wrong clock is the device's to set, and
            // "no access" would send its owner looking elsewhere.
            let now = u64::try_from(history::now()).unwrap_or(0);
            if who.remote && at.is_some_and(|at| at.abs_diff(now) > REMOTE_PROOF_SECONDS) {
                send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("open".into()),
                    message: WRONG_CLOCK.into(),
                });
                return Ok(());
            }
            // A room that is not there for an account of another
            // server is answered before anything of it is read: its
            // group, its channel's rules and the wait for its lock
            // would make the answer for a channel on this server only
            // take longer than the one for a room that does not exist,
            // and the room of such a channel follows from its name.
            // The same is looked up again once the room is held.
            if who.remote
                && (RoomKind::identify(&auth_key, &room).is_none()
                    || db.hidden_from_other_servers(&room).await?)
            {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: NO_ACCESS.into(),
                });
                return Ok(());
            }
            // The id is a hash of the auth key, so a key that fits the id
            // is the room's own, whether or not the room exists yet.
            let stored = db.room(&room).await?;
            let proved = if who.remote {
                remote_proof(
                    state,
                    conn,
                    challenge,
                    &room,
                    hub.as_deref(),
                    at,
                    &auth_key,
                    &proof,
                )
            } else {
                // A room another server hosts never gets here
                // ([`crate::federation::follow`]).
                hub.is_none() && verify_room_proof(&auth_key, challenge, &room, &proof)
            };
            if !proved {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: NO_ACCESS.into(),
                });
                return Ok(());
            }
            // The key an account's signature for its ticket is checked
            // against: the one the account publishes. Looked up before
            // the room is held, since another server may be asked.
            // Only where it is needed: for a ticket to an invite-only
            // channel the account is no member of. Asked ahead of the
            // check under the lock: if the two differ, the ticket is
            // refused for its terms and the device asks again.
            // Not for an account of another server and a channel that
            // is on this server only: asking its server would take
            // longer than the answer for a room that is not there.
            let guest_key = match &accept {
                Some(_)
                    if matches!(db.channel_by_room(&room).await?, Some((None, _)))
                        && !(who.remote && db.room_is_local(&room).await?)
                        && !db.is_member(&room, user_id).await? =>
                {
                    published_key(state, conn, user_id).await?
                }
                _ => None,
            };
            // Held until the room is open, so new rules cannot slip in
            // between checking them and opening.
            let _writing = state.room_locks.lock(&room).await;
            let found = db.channel_by_room(&room).await?;
            // A moved room may still answer with the signed redirect.
            // No new group may start in a public namespace without a
            // matching named channel.
            let fits = match &found {
                Some((Some(name), _)) => {
                    RoomKind::Public.matches(&auth_key, &room)
                        && hermod_proto::channel_room_id(
                            name,
                            &state.config.domain,
                            crate::db::reach_of(db.channel_is_local(&room).await?),
                        ) == room
                }
                Some((None, _)) => RoomKind::Private.matches(&auth_key, &room),
                None => {
                    RoomKind::Private.matches(&auth_key, &room)
                        || db.moved_room(&room).await?.is_some()
                }
            };
            if !fits {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: NO_ACCESS.into(),
                }));
            }
            // This account joins now with a guest pass.
            let mut new_pass = false;
            // A guest whose pass was over was put out as the room opened.
            let mut guests_out = false;
            // An account that is local to this server opens no room that
            // other servers can reach: a channel that is not on this
            // server only, or a room a server follows.
            if who.local
                && ((found.is_some() && !db.room_is_local(&room).await?)
                    || !db.room_followers(&room).await?.is_empty())
            {
                if let Some(watch) = &watch {
                    db.unwatch(&room, watch).await?;
                }
                return Ok(send(RoomEvent::Unreachable {
                    room,
                    hub: state.config.domain.clone(),
                    problem: LookupProblem::LocalAccount,
                }));
            }
            // A channel that lives on this server only is not there for
            // an account of another, nor is a room it moved away from:
            // the answer is the one for a room it holds no key to,
            // whatever it holds. A room this server has nothing of
            // gets the same answer, so the account cannot tell a name
            // such a channel has from a name nothing has: the room of a
            // public channel follows from its name. This server starts
            // no room for another server's account, and follows none.
            // All of it is looked up whatever the first says, so the
            // answer takes as long for the one as for the other.
            let hidden = who.remote && {
                let local = db.room_is_local(&room).await?;
                let moved = db.moved_room(&room).await?.is_some();
                local || (stored.is_none() && found.is_none() && !moved)
            };
            if hidden {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: NO_ACCESS.into(),
                });
                return Ok(());
            }
            // A channel the staff suspended opens for nobody, of this
            // server or another, whatever its rules say.
            if found.is_some() && db.channel_suspended(&room).await? {
                return Ok(send(RoomEvent::ChannelSuspended {
                    room,
                    server: state.config.domain.clone(),
                }));
            }
            if let Some((_, channel)) = &found {
                let account = state.rooms.lock().account(conn);
                let rules = channel.as_ref().and_then(|c| server_rules(c, &room));
                if rules.is_some_and(|r| !r.allows(&account)) {
                    // Nor woken about it.
                    if let Some(watch) = &watch {
                        db.unwatch(&room, watch).await?;
                    }
                    // With the channel's signed state: the device need
                    // not take this server's word for the ban.
                    send(RoomEvent::Banned {
                        room,
                        state: channel.clone(),
                    });
                    return Ok(());
                }
            }
            let is_channel = found.is_some();
            let public_channel = found.as_ref().is_some_and(|(name, _)| name.is_some());
            if is_channel {
                let refuse = |message: &str| RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("open".into()),
                    message: message.into(),
                };
                if db.joins_locked(&room).await? && !continuing(state, conn, user_id, &room).await?
                {
                    return Ok(send(refuse("New joins are locked for this channel.")));
                }
                // An account the staff keep out of public channels: its
                // own, for one of this server's; this server's public
                // channels, for one of another's.
                let public = found.as_ref().is_some_and(|(name, _)| name.is_some());
                if public {
                    let kept_out = if user_id > 0 {
                        db.is_restricted(user_id).await?
                    } else {
                        let account = state.rooms.lock().account(conn);
                        db.is_restricted_remote(&account).await?
                    };
                    if kept_out {
                        if let Some(watch) = &watch {
                            db.unwatch(&room, watch).await?;
                        }
                        return Ok(send(RoomEvent::Restricted {
                            room,
                            server: state.config.domain.clone(),
                        }));
                    }
                }
                // The operator's own list of servers, for people on
                // other servers.
                if user_id < 0 {
                    let account = state.rooms.lock().account(conn);
                    let listed = match hermod_proto::split_address(&account).1 {
                        Some(domain) => db.channel_takes(&room, domain).await?,
                        None => true,
                    };
                    if !listed {
                        if let Some(watch) = &watch {
                            db.unwatch(&room, watch).await?;
                        }
                        return Ok(send(refuse(NOT_FROM_YOUR_SERVER)));
                    }
                }
                // Only so many members: the channel's own number, where
                // the admins gave it one, else the server's for its
                // kind. Server staff count as members like anyone, and
                // so do accounts of other servers.
                let private = found.as_ref().is_some_and(|(name, _)| name.is_none());
                let most = match db.channel_members_most(&room).await? {
                    Some(own) => own,
                    None => state.settings().channels.members(private),
                };
                if most > 0 {
                    let (members, counted) = db.member_status(&room, user_id).await?;
                    // The accounts of one other server hold only a share
                    // of the places, so that no one server fills a
                    // channel with accounts it made up.
                    let of_server = if who.remote && !counted && members < most {
                        let account = state.rooms.lock().account(conn);
                        match hermod_proto::split_address(&account).1 {
                            Some(domain) => Some(db.members_of_server(&room, domain).await?)
                                .filter(|n| *n >= hermod_proto::server_share(most)),
                            None => None,
                        }
                    } else {
                        None
                    };
                    if !counted && (members >= most || of_server.is_some()) {
                        // No member, so not woken about the channel.
                        if let Some(watch) = &watch {
                            db.unwatch(&room, watch).await?;
                        }
                        // How many members an invite-only channel has is
                        // for those who could join it: its staff, and
                        // whoever holds one of its tickets. Its key
                        // alone gets the answer it gets when there is
                        // room.
                        if private && !on_staff(&found, &state.rooms.lock().account(conn)) {
                            let why = match &accept {
                                None => Some(hermod_proto::TicketRefusal::Needed),
                                Some(accept) => {
                                    let record = db.ticket_record(&room, &accept.ticket).await?;
                                    (!record.is_some_and(|r| r.taken_with(&room, accept)))
                                        .then_some(hermod_proto::TicketRefusal::Unknown)
                                }
                            };
                            if let Some(why) = why {
                                return Ok(send(RoomEvent::TicketRefused { room, why }));
                            }
                        }
                        return Ok(send(RoomEvent::ChannelFull {
                            room,
                            members: of_server.unwrap_or(members),
                            from_server: of_server.is_some(),
                        }));
                    }
                }
                // A guest whose pass is over is no member any more,
                // whether or not the sweeper has come round to it. As
                // there, nobody is put out while the clock is not
                // trusted.
                if private {
                    guests_out = crate::guests::end_guests(state, Some(&room)).await?;
                }
                // An invite-only channel takes a new member only with a
                // join ticket: its key alone lets in those who are
                // members already, and its staff.
                if private && !db.is_member(&room, user_id).await? {
                    let account = state.rooms.lock().account(conn);
                    if !on_staff(&found, &account) {
                        // A ticket is never sent. The account's device
                        // signs for it twice. With the ticket's own
                        // key: it holds the ticket, which knowing the
                        // hash does not show. With the account's key:
                        // for this ticket, with what it makes of its
                        // holder. The device signs what the link says,
                        // and a link that says other than the ticket
                        // was changed on the way.
                        let now = u64::try_from(history::now()).unwrap_or(0);
                        let taken = match &accept {
                            None => Err(hermod_proto::TicketRefusal::Needed),
                            Some(accept) => match db.ticket_record(&room, &accept.ticket).await? {
                                Some(record) if accept.proved(&room, &record.key) => {
                                    let agreed = |pass: crate::db::TicketPass| {
                                        join_signed(
                                            accept,
                                            guest_key.as_deref(),
                                            (&room, &account),
                                            pass,
                                            now,
                                        )
                                    };
                                    db.use_ticket(&room, &accept.ticket, &account, &agreed)
                                        .await?
                                        .map(|pass| (pass, accept, record))
                                }
                                _ => Err(hermod_proto::TicketRefusal::Unknown),
                            },
                        };
                        let (pass, accept, record) = match taken {
                            Ok(taken) => taken,
                            Err(why) => {
                                if guests_out {
                                    drop_emptied(state, &room).await?;
                                }
                                // Put out while this device was away,
                                // or a guest whose pass ended: not
                                // woken about the channel any more.
                                if let Some(watch) = &watch {
                                    db.unwatch(&room, watch).await?;
                                }
                                return Ok(send(RoomEvent::TicketRefused { room, why }));
                            }
                        };
                        // A member from here on, whatever becomes of
                        // this connection: the use is taken. What the
                        // account signed, and the ticket as its maker
                        // signed it, stay with the membership: the
                        // account's devices show the members' devices
                        // both. The end of a guest pass and
                        // listen-only are written with the membership
                        // itself, so that the one is never there
                        // without the other.
                        let guest_until = pass
                            .guest
                            .map(|seconds| history::now() + i64::from(seconds));
                        db.join_with_ticket(
                            &room,
                            user_id,
                            accept,
                            &record,
                            guest_until,
                            pass.listener,
                        )
                        .await?;
                        new_pass = guest_until.is_some() || pass.listener;
                    }
                }
            }
            let channel = found.and_then(|(_, s)| s);
            let (admins, limit) = channel_rules(&room, &channel);
            let talk_limit = effective_limit(state, limit);
            let retention =
                history::retention(state, &room, is_channel.then_some(&channel)).await?;
            let last = db.last_seq(&room).await?;
            let moved = db.moved_room(&room).await?;
            if who.remote
                && let Some(federation) = &state.federation
            {
                // What the room keeps goes to this account's server too:
                // from before the device is in the room, so that nothing
                // kept between the two is missed there.
                let account = state.rooms.lock().account(conn);
                let first = !is_channel && db.room_followers(&room).await?.is_empty();
                federation.follow(&room, &account).await?;
                // Another server reaches the room from now on. The
                // accounts in it that are local to this server are put
                // out, as when they ask to open such a room. A channel
                // has none in it: it is open to other servers or it is
                // not, from the start.
                if first {
                    crate::actions::put_local_out_of(state, &room).await?;
                }
            }
            let watched = watch.clone();
            let opened = {
                let mut rooms = state.rooms.lock();
                let most = state.config.limits.rooms_per_connection;
                let opened = rooms.open(conn, &room, auth_key, watch, most);
                if opened.is_some() {
                    rooms.set_channel(&room, admins, limit);
                    rooms.set_listeners(&room, rule_listeners(&room, &channel));
                    rooms.set_most_quality(&room, rule_quality(&room, &channel));
                    rooms.set_retention(&room, retention, true);
                    rooms.set_moved(&room, moved.is_some());
                }
                opened
            };
            let Some((sub, others)) = opened else {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Too many conversations open.".into(),
                }));
            };
            // What the staff decide is written down before they look
            // for who has the room open. This open looked before it was
            // in the room, so it looks once more now that it is: one of
            // the two sees the other, and nobody the staff keep out
            // stays in until the next look round.
            if let Some(event) =
                kept_out_since(state, conn, user_id, &room, is_channel, public_channel).await?
            {
                state.rooms.lock().leave(conn, &room);
                if let Some(watch) = &watched {
                    db.unwatch(&room, watch).await?;
                }
                return Ok(send(event));
            }
            if is_channel {
                db.note_member(&room, user_id).await?;
            }
            // With this account written down as a member: a server
            // whose only people in the channel were guests that were
            // just put out has nobody left in it.
            if guests_out {
                drop_emptied(state, &room).await?;
            }
            // The ticket this account joined with, as its maker signed
            // it: its devices put it into their changes to the
            // encrypted group, where the members' devices check it.
            // With it, what the account signed to join: the device
            // shows both, and the members' devices check both.
            let (ticket, accept) = match db.join_of(&room, user_id).await? {
                Some((accept, Some(ticket))) if is_channel => {
                    (Some(ticket), Some(Box::new(accept)))
                }
                _ => (None, None),
            };
            send(RoomEvent::Opened {
                room: room.clone(),
                sub,
                exists: stored.is_some(),
                others,
                talk_limit,
                quality: state.settings.read().voice_quality,
                packet_ms: state.settings.read().voice_packet_ms,
                channel,
                retention,
                last,
                ticket,
                accept,
            });
            if let Some(keep) = keep
                && let Some(c) = state.rooms.lock().conns.get_mut(&conn)
            {
                c.keeps.insert(room.clone(), keep);
            }
            // Changes to the group that wait are carried out, by this
            // device if it is asked.
            crate::dues::opened(state, &room).await?;
            // History a member's device handed this account's device.
            crate::handoffs::deliver(state, &room).await?;
            if is_channel {
                // Every copy kept: the device takes the one the rules pin.
                for (epoch, data) in db.welcomes(&room).await? {
                    send(RoomEvent::Welcome {
                        room: room.clone(),
                        epoch,
                        data,
                    });
                }
                // This server's own accounts are told of a channel that
                // other servers can reach.
                if !who.remote && !db.channel_is_local(&room).await? {
                    send(RoomEvent::ChannelOpen { room: room.clone() });
                }
                // Who is here on a guest pass, and until when, and who
                // joined with a listen-only ticket: to the room, when
                // this account just joined with either.
                let passes = crate::guests::passes(state, &room).await?;
                if let RoomEvent::Passes {
                    guests, listeners, ..
                } = &passes
                    && !(guests.is_empty() && listeners.is_empty())
                {
                    if new_pass {
                        state.rooms.lock().broadcast_all(&room, &passes);
                    } else {
                        send(passes);
                    }
                }
                // An invite-only channel on the public list: its members
                // are told it is, and its admins who waits to be let in.
                if let Some(listing) = db.listing(&room).await? {
                    send(RoomEvent::ChannelListed {
                        room: room.clone(),
                        listing: Some(listing),
                    });
                    if state.rooms.lock().level_of(&room, conn) >= Some(Level::Admin) {
                        let waiting = shown_requests(state, &room).await?;
                        if !waiting.is_empty() {
                            send(RoomEvent::JoinRequests { room, waiting });
                        }
                    }
                }
            } else if let Some((new_room, epoch, data, version, signature)) = moved {
                send(RoomEvent::Moved {
                    room,
                    new_room,
                    version,
                    signature,
                    epoch,
                    data,
                });
            }
        }
        RoomRequest::CreateTicket {
            room,
            hash,
            key,
            label,
            expires_in,
            uses,
            guest,
            listener,
            made,
            signature,
        } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("create_ticket".into()),
                message: message.into(),
            };
            let Some(rules) = ticket_rules(state, conn, &room).await? else {
                return Ok(send(err(TICKETS_NOT_HERE)));
            };
            if !state.throttle.ticket(user_id) {
                return Ok(send(err(crate::TOO_MANY_LINKS)));
            }
            let terms = hermod_proto::TicketTerms {
                label,
                expires_in,
                uses,
                guest,
                listener,
            };
            let terms = match terms.checked() {
                // A hash, an Ed25519 key and an Ed25519 signature: what
                // is kept for the members' devices is of a known size.
                Ok(terms) if hash.len() == 32 && key.len() == 32 && signature.len() == 64 => terms,
                Ok(_) => return Ok(send(err("That invite link cannot be made."))),
                Err(why) => return Ok(send(err(&why.to_string()))),
            };
            // The maker's device signs the hash, the ticket's key and
            // every term, with the room, the maker and the time, so a
            // server that passes the request on changes nothing of
            // it. One from the channel's staff is checked
            // here against the signed staff list. A member's is kept
            // as it came: the key that counts for it is the one in the
            // member's credentials in the encrypted group, which this
            // server does not see, and the members' devices check it.
            let account = state.rooms.lock().account(conn);
            let record = hermod_proto::TicketRecord {
                hash: hash.clone(),
                key,
                label: terms.label.clone(),
                expires_in: terms.expires_in,
                uses: terms.uses,
                guest: terms.guest,
                listener: terms.listener,
                by: account.clone(),
                made,
                signature,
            };
            let now = u64::try_from(history::now()).unwrap_or(0);
            if made.abs_diff(now) > hermod_proto::TICKET_MADE_SKEW {
                return Ok(send(err(
                    "That invite link was signed at another time than this server has. Check the clock of your device.",
                )));
            }
            // As for whatever else the staff sign: the key on the staff
            // list says who signed, and from a device on another server
            // the list's address is the account's too.
            let (admins, on_staff) = {
                let rooms = state.rooms.lock();
                (rooms.admins(&room), rooms.level_of(&room, conn).is_some())
            };
            let by_staff = admins.iter().any(|a| {
                (!by.remote || hermod_proto::same_address(&a.address, &account))
                    && record.holds(&room, &a.key)
            });
            if on_staff && !by_staff {
                return Ok(send(err(
                    "That invite link is not the one a member of the channel's staff signed.",
                )));
            }
            // Any member, unless the channel keeps it to its staff.
            if rules.no_member_invites && !by_staff {
                return Ok(send(err(
                    "Only this channel's staff can invite people to it.",
                )));
            }
            let hermod_proto::TicketTerms {
                label,
                expires_in,
                uses,
                guest,
                listener,
            } = terms;
            let expires_at = crate::db::ends_at(expires_in);
            // A pass gives no more than its holder has. A guest's own
            // link would outlast the guest: it would let them back in
            // when their time ends, for good. A Listener's would let in
            // someone who talks.
            let (listens, member) = {
                let rooms = state.rooms.lock();
                (rooms.listens_only(&room, conn), rooms.user_id(conn))
            };
            if listens && !listener {
                return Ok(send(err(
                    "You listen in this channel, so an invite link you make is listen-only.",
                )));
            }
            if let Some(member) = member
                && db.is_guest(&room, member).await?
            {
                return Ok(send(err(
                    "You are a guest of this channel. Guests cannot invite people to it.",
                )));
            }
            let made = db
                .create_pass(
                    &room,
                    &hash,
                    &account,
                    label.as_deref(),
                    expires_at,
                    uses,
                    crate::db::TicketPass { guest, listener },
                    Some(&record),
                )
                .await?;
            match made {
                Some(id) => send(RoomEvent::TicketCreated { room, id, hash }),
                None => send(err(&format!(
                    "This channel has {} open invite links, the most it can have. Revoke one first.",
                    hermod_proto::MOST_JOIN_TICKETS
                ))),
            }
        }
        RoomRequest::ListTickets { room, signature } => {
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("list_tickets".into()),
                    message: TICKETS_NOT_HERE.into(),
                }));
            }
            let all = signature.is_some_and(|sig| {
                signer_level(state, by, &room, hermod_proto::TICKET_LIST_ACTION, &sig)
                    >= Some(Level::Admin)
            });
            let account = state.rooms.lock().account(conn);
            let tickets = db.tickets(&room, (!all).then_some(&account)).await?;
            send(RoomEvent::Tickets { room, tickets });
        }
        RoomRequest::RevokeTicket {
            room,
            id,
            signature,
        } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("revoke_ticket".into()),
                message: message.into(),
            };
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(err(TICKETS_NOT_HERE)));
            }
            let action = hermod_proto::ticket_revoke_action(id);
            let any = signature.is_some_and(|sig| {
                signer_level(state, by, &room, &action, &sig) >= Some(Level::Admin)
            });
            let account = state.rooms.lock().account(conn);
            if db
                .revoke_ticket(&room, id, (!any).then_some(&account))
                .await?
            {
                send(RoomEvent::TicketsRevoked { room, count: 1 });
            } else {
                send(err(
                    "This channel has no such invite link that you can revoke.",
                ));
            }
        }
        RoomRequest::RevokeTickets { room, signature } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("revoke_tickets".into()),
                message: message.into(),
            };
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(err(TICKETS_NOT_HERE)));
            }
            let action = hermod_proto::TICKET_REVOKE_ALL_ACTION;
            if signer_level(state, by, &room, action, &signature) < Some(Level::Admin) {
                return Ok(send(err(
                    "Only the channel's Admins and Owners can revoke all its invite links.",
                )));
            }
            let count = db.revoke_tickets(&room).await?;
            send(RoomEvent::TicketsRevoked { room, count });
        }
        RoomRequest::KeepGuest { room, action } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("keep_guest".into()),
                message: message.into(),
            };
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(err(TICKETS_NOT_HERE)));
            }
            if action_level(state, &room, &action, ActionKind::KeepGuest) < Some(Level::Admin) {
                return Ok(send(err(
                    "Only the channel's Admins and Owners can make a guest a member.",
                )));
            }
            let who = action.action.account.clone();
            let domain = &state.config.domain;
            let guest = db
                .guests(Some(&room), None, domain)
                .await?
                .into_iter()
                .find(|g| hermod_proto::same_address(&g.address, &who));
            let kept = match guest {
                Some(guest) if db.keep_guest(&room, guest.user_id).await? => Some(guest.user_id),
                _ => None,
            };
            let Some(kept) = kept else {
                return Ok(send(err("That account is not a guest of this channel.")));
            };
            db.keep_action(&room, kept, &action).await?;
            let passes = crate::guests::passes(state, &room).await?;
            state.rooms.lock().broadcast_all(&room, &passes);
        }
        RoomRequest::ClearListener { room, action } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("clear_listener".into()),
                message: message.into(),
            };
            if ticket_rules(state, conn, &room).await?.is_none() {
                return Ok(send(err(TICKETS_NOT_HERE)));
            }
            if action_level(state, &room, &action, ActionKind::ClearListener) < Some(Level::Admin) {
                return Ok(send(err(
                    "Only the channel's Admins and Owners can make a Listener a member.",
                )));
            }
            let who = action.action.account.clone();
            for (user_id, address, _) in db.ticket_listeners(&room, &state.config.domain).await? {
                if hermod_proto::same_address(&address, &who) {
                    db.set_listener(&room, user_id, false).await?;
                    db.keep_action(&room, user_id, &action).await?;
                }
            }
            // Told whether or not it changed anything: the rules may
            // still list the account.
            let passes = crate::guests::passes(state, &room).await?;
            state.rooms.lock().broadcast_all(&room, &passes);
        }
        RoomRequest::Leave { room } => state.rooms.lock().leave(conn, &room),
        RoomRequest::LeaveChannel { room, leave } => {
            if !valid_room(&room) {
                return Ok(());
            }
            // What the device signed to leave the group goes to those
            // still in it, whose devices take its place out.
            // A device that was not connected when its account left sends
            // its own leave later, without the room open: taken from an
            // account that left lately.
            if let Some(leave) = leave.filter(|l| l.room == room)
                && (open(&room)
                    || db
                        .may_leave(&room, user_id, history::now() - crate::dues::KEEP_SECONDS)
                        .await?)
            {
                crate::dues::raise(state, &room, Due::Left { leave }).await?;
            }
            // Held as an open of the room holds it: the place is given
            // up before anyone else is counted for it.
            let _writing = state.room_locks.lock(&room).await;
            state.rooms.lock().leave(conn, &room);
            if is_channel_room(db, &room).await? && db.forget_member(&room, user_id).await? {
                // A ticket ends with its maker's place.
                let account = state.rooms.lock().account(conn);
                db.revoke_tickets_of(&room, &account).await?;
                // A server whose last account in the channel left has
                // nobody to follow it for.
                drop_emptied(state, &room).await?;
            }
        }
        RoomRequest::Visibility { hidden } => state.rooms.lock().set_hidden(conn, hidden),
        RoomRequest::Close { room } => {
            if !open(&room) {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                });
                return Ok(());
            }
            // Channels' rooms are made so nobody can close them.
            if is_channel_room(db, &room).await? || !db.delete_room(&room).await? {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That conversation cannot be closed.".into(),
                });
                return Ok(());
            }
            state.rooms.lock().closed(&room);
        }
        RoomRequest::Fetch { room, from_epoch } => {
            if !open(&room) {
                reject(state, conn, room, "Open the conversation first.");
                return Ok(());
            }
            let Some((epoch, info, tree)) = db.room_group(&room).await? else {
                send(RoomEvent::State {
                    room,
                    epoch: None,
                    commits: vec![],
                    group_info: None,
                });
                return Ok(());
            };
            let mut commits = Vec::new();
            let mut caught_up = false;
            if let Some(from) =
                from_epoch.filter(|f| *f <= epoch && epoch - *f <= MAX_FETCH_COMMITS)
            {
                let found = db.room_commits(&room, from).await?;
                let bytes: usize = found.iter().map(|c| c.commit.len()).sum();
                // With any gone, or too many to send, the device joins
                // afresh instead.
                if found.len() as u64 == epoch - from && bytes <= MAX_FETCH_BYTES {
                    commits = found;
                    caught_up = true;
                }
            }
            send(RoomEvent::State {
                room: room.clone(),
                epoch: Some(epoch),
                commits,
                group_info: (!caught_up).then_some(info),
            });
            // A device that joins needs the tree too, in parts.
            // A room with no tree, as one that grew past the cap, sends
            // one empty part.
            if !caught_up {
                state.rooms.lock().fetched_to_join(conn, &room);
                let parts: Vec<&[u8]> = if tree.is_empty() {
                    vec![&[]]
                } else {
                    tree.chunks(TREE_PART).collect()
                };
                let last = parts.len() - 1;
                for (n, part) in parts.into_iter().enumerate() {
                    send(RoomEvent::Tree {
                        room: room.clone(),
                        epoch,
                        data: part.to_vec(),
                        more: n < last,
                    });
                }
            }
        }
        RoomRequest::Tree {
            room,
            epoch,
            data,
            more,
        } => {
            if !open(&room) {
                reject(state, conn, room, "Open the conversation first.");
                return Ok(());
            }
            state.rooms.lock().tree_part(conn, room, epoch, &data, more);
        }
        RoomRequest::Create {
            room,
            group_info,
            closable,
        } => {
            if !open(&room) {
                reject(state, conn, room, "Open the conversation first.");
                return Ok(());
            }
            if group_info.len() > MAX_GROUP_MESSAGE {
                reject(
                    state,
                    conn,
                    room,
                    "Something went wrong (the GroupInfo is too large). Try again.",
                );
                return Ok(());
            }
            // A channel's room must not be deletable: whoever made it
            // could otherwise wipe it for everyone.
            if closable && is_channel_room(db, &room).await? {
                reject(
                    state,
                    conn,
                    room,
                    "Something went wrong (a channel's room cannot be closable). Try again.",
                );
                return Ok(());
            }
            // The auth key it was opened with was checked against the proof.
            let Some(auth_key) = state.rooms.lock().pending_key(conn, &room) else {
                reject(state, conn, room, "Open the conversation again.");
                return Ok(());
            };
            let taken = state.rooms.lock().take_tree(conn, &room, 0);
            let tree = match taken {
                Ok(tree) => tree,
                Err(why) => {
                    reject(state, conn, room, why);
                    return Ok(());
                }
            };
            // An account elsewhere is held to the same number a day, by
            // its address.
            if who.remote {
                let account = state.rooms.lock().account(conn);
                if !state
                    .federation
                    .as_ref()
                    .is_some_and(|f| f.may_make_room(&account))
                {
                    reject(
                        state,
                        conn,
                        room,
                        "You have reached today's limit of new conversations. Try again tomorrow.",
                    );
                    return Ok(());
                }
            }
            match db
                .create_room(
                    &room,
                    &auth_key,
                    &group_info,
                    &tree,
                    closable,
                    (!who.remote).then_some(user_id),
                )
                .await?
            {
                Ok(true) => send(RoomEvent::Accepted { room, epoch: 0 }),
                Ok(false) => reject(state, conn, room, "Someone else started it first."),
                Err(message) => reject(state, conn, room, &message),
            }
        }
        RoomRequest::Commit {
            room,
            epoch,
            commit,
            group_info,
            dues,
        } => {
            if !open(&room) {
                reject(state, conn, room, "Open the conversation first.");
                return Ok(());
            }
            if commit.len() > MAX_GROUP_MESSAGE || group_info.len() > MAX_GROUP_MESSAGE {
                reject(
                    state,
                    conn,
                    room,
                    "Something went wrong (the commit is too large). Try again.",
                );
                return Ok(());
            }
            let taken = state.rooms.lock().take_tree(conn, &room, epoch + 1);
            let tree = match taken {
                Ok(tree) => tree,
                Err(why) => {
                    reject(state, conn, room, why);
                    return Ok(());
                }
            };
            // Each commit goes to everyone in the room and is kept for a
            // while: one account may not make them faster than devices
            // joining and tidying ever need to.
            if !state.throttle.commit(user_id) {
                reject(state, conn, room, "Too many member changes. Wait a minute.");
                return Ok(());
            }
            // What this account signed to join with a ticket goes with
            // its commits, where its ticket is kept too: a device that
            // comes into the group shows the ticket, and the members'
            // devices check the two against each other.
            let accept = db
                .join_of(&room, user_id)
                .await?
                .and_then(|(accept, ticket)| ticket.map(|_| accept));
            match db
                .commit_room(&room, epoch, &commit, &group_info, &tree, accept.as_ref())
                .await?
            {
                Some(new_epoch) => {
                    {
                        let mut rooms = state.rooms.lock();
                        rooms.joined(conn, &room);
                        // The sender hears first, so its next commit cannot overtake.
                        rooms.send(
                            conn,
                            &RoomEvent::Accepted {
                                room: room.clone(),
                                epoch: new_epoch,
                            },
                        );
                        rooms.committed(conn, &room, epoch, commit, accept);
                    }
                    // The commit is taken and its sender told so: a
                    // failure here must not reach it as a refusal.
                    if !dues.is_empty()
                        && let Err(e) = crate::dues::carried(state, conn, &room, &dues).await
                    {
                        tracing::error!("counting dues carried out: {e:#}");
                    }
                }
                None => reject(
                    state,
                    conn,
                    room,
                    "This conversation changed while you were sending. Try again.",
                ),
            }
        }
        RoomRequest::Post { room, to, data } => {
            if data.len() > MAX_NOTE {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That request is too large.".into(),
                });
                return Ok(());
            }
            let Some(permit) = db
                .send_permit(&room, user_id, session().as_deref(), None)
                .await?
            else {
                return Ok(paused(&room, "post"));
            };
            let rooms = state.rooms.lock();
            if permit.send(|| rooms.post(conn, &room, to, data)).is_none() {
                drop(rooms);
                paused(&room, "post");
            }
        }
        RoomRequest::TalkStart {
            room,
            note,
            quality,
            admin,
            owner,
        } => {
            if state.rooms.lock().listens_only(&room, conn) {
                return Ok(send(RoomEvent::ListenOnly { room }));
            }
            let owner = owner.filter(|o| o.len() == OWNER_LEN);
            let takeover = admin.and_then(|sig| signer_level(state, by, &room, "talk", &sig));
            if note.len() > MAX_NOTE {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That request is too large.".into(),
                });
                return Ok(());
            }
            // The group's epoch now goes with a recording of the turn,
            // for devices to find its keys when they play it later.
            let keeps_voice = state
                .rooms
                .lock()
                .retention(&room)
                .is_some_and(Retention::keeps_voice);
            let epoch = if keeps_voice {
                db.room(&room).await?.map(|(_, epoch, _)| epoch)
            } else {
                None
            };
            let limits = {
                let settings = state.settings.read();
                (settings.voice_quality, settings.voice_packet_ms)
            };
            let Some(permit) = db
                .send_permit(&room, user_id, session().as_deref(), epoch)
                .await?
            else {
                return Ok(paused(&room, "talk_start"));
            };
            let listening = {
                let mut rooms = state.rooms.lock();
                rooms.stop_paused();
                let Some(accepted) = permit.send(|| {
                    rooms.talk_start(
                        conn, &room, &permit, note, takeover, epoch, owner, quality, limits,
                    )
                }) else {
                    drop(rooms);
                    return Ok(paused(&room, "talk_start"));
                };
                accepted
            };
            if let Some(listening) = listening {
                db.note_said(&room, history::now()).await?;
                // The servers that follow the room wake their own
                // people's devices.
                if let Some(federation) = &state.federation
                    && state.rooms.lock().followed(&room)
                {
                    tokio::spawn(federation.clone().wake(state.clone(), room.clone()));
                }
                tokio::spawn(crate::push::talk(state.clone(), room, listening));
            }
        }
        RoomRequest::TalkEnd => state.rooms.lock().talk_end(conn, None),
        RoomRequest::DueRefused { room, id, reason } => {
            if open(&room) {
                crate::dues::refused(state, conn, &room, id, reason).await?;
            }
        }
        RoomRequest::Kick { room, action } => {
            if !open(&room) {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                });
                return Ok(());
            }
            // Signed for this room by one of its staff, as they are
            // now, for the members' devices to check too.
            let Some(level) = action_level(state, &room, &action, ActionKind::Kick) else {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Only channel staff can do that.".into(),
                });
                return Ok(());
            };
            let account = action.action.account.clone();
            // Held as an open of the room holds it: the place is taken
            // away before anyone else is counted for it, and not while
            // the account is being let in.
            let _writing = state.room_locks.lock(&room).await;
            // Nobody acts on someone above them, or of their own rank:
            // only on those below.
            let recorded = db.signed_kick(&room, &action, history::now()).await?;
            if recorded == Some(false) {
                return Ok(send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("kick".into()),
                    message: KICK_REFUSED.into(),
                }));
            }
            let watches = {
                let mut rooms = state.rooms.lock();
                rooms.stop_paused();
                if rooms
                    .level_of_account(&room, &account)
                    .is_some_and(|l| l >= level)
                {
                    None
                } else {
                    Some(rooms.kick(&room, &account))
                }
            };
            let Some(watches) = watches else {
                return Ok(send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("kick".into()),
                    message: KICK_REFUSED.into(),
                }));
            };
            for watch in watches {
                db.unwatch(&room, &watch).await?;
            }
            // In an invite-only channel a kick ends the membership,
            // whether or not the account was connected, and with it
            // the tickets the account made: the account comes back
            // only with a ticket it has not used before. The members'
            // devices take nobody into the encrypted group without
            // one, so a member this server still counted would be put
            // out by them at once. A public channel takes anyone, and
            // a kick there ends nothing.
            if let Some((None, _)) = db.channel_by_room(&room).await? {
                db.forget_members(&room, &state.config.domain, &|address| {
                    !hermod_proto::same_address(address, &account)
                })
                .await?;
                // A server whose last account in the channel was put
                // out has nobody to follow it for.
                drop_emptied(state, &room).await?;
            }
            if recorded.is_none() {
                crate::dues::raise(
                    state,
                    &room,
                    Due::Kicked {
                        action: Box::new(action),
                    },
                )
                .await?;
            }
        }
        RoomRequest::SetPolicy { room, policy } => {
            if !open(&room) {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                });
                return Ok(());
            }
            if policy.policy.len() > MAX_POLICY_BYTES {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Those channel settings are too long.".into(),
                });
                return Ok(());
            }
            let _writing = state.room_locks.lock(&room).await;
            let Some((name, Some(mut current))) = db.channel_by_room(&room).await? else {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "This channel has no staff.".into(),
                });
                return Ok(());
            };
            let Some(admins) = current.admins(None) else {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "This channel has no staff.".into(),
                });
                return Ok(());
            };
            // Signed by one of the channel's admins, under its newest
            // roster.
            let before = server_rules(&current, &room);
            let Some(rules) = policy.as_signed(&admins.roster.admins, admins.roster.index) else {
                // Signed under a roster that has been replaced since:
                // another admin changed the admins first. Send what the
                // channel has now, for the change to be made again on top.
                let stale =
                    serde_json::from_slice::<hermod_proto::moderation::Policy>(&policy.policy)
                        .is_ok_and(|p| p.roster < admins.roster.index);
                if stale {
                    let (_, limit) = channel_rules(&room, &Some(current.clone()));
                    send(RoomEvent::RulesOutdated {
                        room: room.clone(),
                        state: current,
                        talk_limit: effective_limit(state, limit),
                    });
                    return Ok(());
                }
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: RULES_REFUSED.into(),
                });
                return Ok(());
            };
            let version = policy_version(&current);
            if rules.room != room {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Those rules are for another channel.".into(),
                });
                return Ok(());
            }
            let reach = crate::db::reach_of(db.channel_is_local(&room).await?);
            if let Some(message) = unfit(&rules, &state.config.domain, reach) {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: message.into(),
                });
                return Ok(());
            }
            // Whether a channel is invite-only goes with its room, which
            // comes from a random key or from its name: only moving the
            // channel to another room changes it.
            if rules.private != name.is_none() {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: if rules.private {
                        "This channel is not invite-only.".into()
                    } else {
                        "This channel is invite-only.".into()
                    },
                });
                return Ok(());
            }
            if rules.version <= version {
                // Another admin got there first: send what the channel has
                // now, for the change to be made again on top of it.
                let (_, limit) = channel_rules(&room, &Some(current.clone()));
                send(RoomEvent::RulesOutdated {
                    room: room.clone(),
                    state: current,
                    talk_limit: effective_limit(state, limit),
                });
                return Ok(());
            }
            if bans_a_peer(&admins.roster.admins, &policy.by, before.as_ref(), &rules) {
                send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("ban".into()),
                    message: BAN_REFUSED.into(),
                });
                return Ok(());
            }
            current.policy = Some(policy);
            db.set_channel_state(&state.config.domain, &room, &current)
                .await?;
            // The admins took the welcome message away.
            if rules.welcome.is_none() {
                db.delete_welcome(&room).await?;
            }
            let ruled = current.clone();
            channel_changed(state, &room, current);
            // Due before any later due is acted on: each device fetches
            // the rules and staff list that hold now.
            crate::dues::raise(state, &room, Due::Rules).await?;
            // Rules that keep out someone the rules before let in: the
            // members' devices take out the devices of anyone in the
            // group the new rules ban.
            state.rooms.lock().stop_paused();
            if bans_more(before.as_ref(), &rules) && !db.observes(&room).await? {
                crate::dues::raise(
                    state,
                    &room,
                    Due::Banned {
                        version: rules.version,
                    },
                )
                .await?;
            }
            crate::guests::settle_listeners(state, &room, &rules).await?;
            // Whoever the rules now keep out is no member, and holds
            // none of the channel's places.
            if !rules.banned.is_empty() || !rules.servers.is_empty() {
                db.forget_members(&room, &state.config.domain, &|address| {
                    rules.allows(address)
                })
                .await?;
            }
            let watches = state.rooms.lock().rule_out(&room, &ruled);
            for watch in watches {
                db.unwatch(&room, &watch).await?;
            }
            drop_untaken(state, &room, &rules).await?;
            drop_emptied(state, &room).await?;
        }
        RoomRequest::SetAdmins {
            room,
            roster,
            policy,
        } => {
            let err = |message: &str| RoomEvent::Error {
                room: None,
                request: None,
                message: message.into(),
            };
            if !open(&room) {
                return Ok(send(err("Open the conversation first.")));
            }
            if policy.policy.len() > MAX_POLICY_BYTES || roster.roster.len() > MAX_ROSTER {
                return Ok(send(err("Those channel settings are too long.")));
            }
            if !state.throttle.edit(user_id) {
                return Ok(send(err("Too many channel changes. Wait a minute.")));
            }
            let _writing = state.room_locks.lock(&room).await;
            let found = db.channel_by_room(&room).await?;
            let Some((name, Some(mut current))) = found else {
                return Ok(send(err("This channel has no staff.")));
            };
            let version = policy_version(&current);
            let before = server_rules(&current, &room);
            // The next roster in the channel's chain: signed by one of its
            // current admins, with the hash of the roster before.
            if let Some(problem) = roster_refused(&current, &roster) {
                return Ok(send(err(problem)));
            }
            if !current.extend(roster) {
                // Most likely another admin changed the roster first: here
                // is what the channel has now, to make the change again.
                let (_, limit) = channel_rules(&room, &Some(current.clone()));
                send(RoomEvent::RulesOutdated {
                    room: room.clone(),
                    state: current,
                    talk_limit: effective_limit(state, limit),
                });
                return Ok(());
            }
            // With it, the rules signed again under the new roster by one
            // of its admins: rules signed under the old one no longer count.
            let admins = current.admins(None);
            let rules = admins
                .as_ref()
                .and_then(|a| policy.as_signed(&a.roster.admins, a.roster.index));
            let Some(rules) = rules else {
                return Ok(send(err(
                    "Those rules are not signed by an Admin or Owner in the new staff list, or they keep out someone with a higher role than the signer.",
                )));
            };
            if rules.room != room || rules.private != name.is_none() {
                return Ok(send(err("Those rules are for another channel.")));
            }
            let reach = crate::db::reach_of(db.channel_is_local(&room).await?);
            if let Some(message) = unfit(&rules, &state.config.domain, reach) {
                return Ok(send(err(message)));
            }
            if reach == Reach::Federated
                && let Some(admins) = &admins
                && let Some(message) = local_on_staff(state, &admins.roster.admins).await?
            {
                return Ok(send(err(&message)));
            }
            if rules.version <= version {
                return Ok(send(err("Those rules are older than the channel's.")));
            }
            // By the new staff list: someone taken off it, or moved
            // below the signer by it, can be banned in the same change.
            if admins
                .as_ref()
                .is_some_and(|a| bans_a_peer(&a.roster.admins, &policy.by, before.as_ref(), &rules))
            {
                return Ok(send(err(BAN_REFUSED)));
            }
            current.policy = Some(policy);
            current.trim();
            db.set_channel_state(&state.config.domain, &room, &current)
                .await?;
            if rules.welcome.is_none() {
                db.delete_welcome(&room).await?;
            }
            let ruled = current.clone();
            channel_changed(state, &room, current);
            // Due before any later due is acted on: each device fetches
            // the rules and staff list that hold now.
            crate::dues::raise(state, &room, Due::Rules).await?;
            // Rules that keep out someone the rules before let in: the
            // members' devices take out the devices of anyone in the
            // group the new rules ban.
            state.rooms.lock().stop_paused();
            if bans_more(before.as_ref(), &rules) && !db.observes(&room).await? {
                crate::dues::raise(
                    state,
                    &room,
                    Due::Banned {
                        version: rules.version,
                    },
                )
                .await?;
            }
            crate::guests::settle_listeners(state, &room, &rules).await?;
            // Whoever the rules now keep out is no member, and holds
            // none of the channel's places.
            if !rules.banned.is_empty() || !rules.servers.is_empty() {
                db.forget_members(&room, &state.config.domain, &|address| {
                    rules.allows(address)
                })
                .await?;
            }
            let watches = state.rooms.lock().rule_out(&room, &ruled);
            for watch in watches {
                db.unwatch(&room, &watch).await?;
            }
            drop_untaken(state, &room, &rules).await?;
            drop_emptied(state, &room).await?;
        }
        RoomRequest::Watch {
            room,
            watch,
            endpoint,
            p256dh,
            auth,
        } => {
            if !open(&room) {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                });
                return Ok(());
            }
            match checked_watch(state, user_id, &watch, &endpoint, &p256dh, &auth) {
                Ok((p256dh, auth)) => {
                    if db.watch(&room, &watch, &endpoint, &p256dh, &auth).await? {
                        // Set while listening: no pushes until it leaves.
                        state.rooms.lock().listen(conn, &room, Some(watch));
                    } else {
                        send(RoomEvent::Error {
                            room: None,
                            request: None,
                            message: NO_MORE_WATCHES.into(),
                        });
                    }
                }
                Err(message) => send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message,
                }),
            }
        }
        RoomRequest::Unwatch { room, watch } => {
            if open(&room) {
                db.unwatch(&room, &watch).await?;
                state.rooms.lock().listen(conn, &room, None);
            }
        }
        RoomRequest::Seen { room, item } => {
            if !open(&room) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                }));
            }
            if item.data.len() > MAX_SEEN_ITEM {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That request is too large.".into(),
                }));
            }
            if is_channel_room(db, &room).await? {
                return Ok(send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("seen".into()),
                    message: SEEN_CONTACTS_ONLY.into(),
                }));
            }
            // Past the limit, dropped: the next one says as much.
            if !state.throttle.seen(user_id) {
                return Ok(());
            }
            let at = history::now();
            let Some(permit) = db
                .send_permit(&room, user_id, session().as_deref(), Some(item.epoch))
                .await?
            else {
                return Ok(paused(&room, "seen"));
            };
            if !db
                .put_seen(&room, user_id, at, item.epoch, &item.data)
                .await?
            {
                return Ok(paused(&room, "seen"));
            }
            let rooms = state.rooms.lock();
            let _ = permit.send(|| {
                rooms.broadcast_except(
                    &room,
                    conn,
                    &RoomEvent::Seen {
                        room: room.clone(),
                        at,
                        item,
                    },
                )
            });
        }
        RoomRequest::SeenGet { room } => {
            if !open(&room) || !state.throttle.history(user_id) {
                return Ok(());
            }
            for (at, epoch, data) in db.seen(&room, user_id).await? {
                send(RoomEvent::Seen {
                    room: room.clone(),
                    at,
                    item: hermod_proto::HistoryItem { epoch, data },
                });
            }
        }
        RoomRequest::Nudge { room, data, admin } => {
            if !open(&room) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                }));
            }
            if state.rooms.lock().listens_only(&room, conn) {
                return Ok(send(RoomEvent::ListenOnly { room }));
            }
            if data.len() > MAX_NOTE {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "That request is too large.".into(),
                }));
            }
            // A whole channel only by its admins.
            let channel = is_channel_room(db, &room).await?;
            if channel
                && admin
                    .and_then(|sig| signer_level(state, by, &room, "nudge", &sig))
                    .is_none()
            {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message:
                        "Only channel staff (Moderators, Admins and Owners) can nudge the whole channel."
                            .into(),
                }));
            }
            if !state
                .throttle
                .nudge(user_id, channel.then_some(room.as_str()))
            {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "You just sent a nudge. Wait a few seconds.".into(),
                }));
            }
            let Some(permit) = db
                .send_permit(&room, user_id, session().as_deref(), None)
                .await?
            else {
                return Ok(paused(&room, "nudge"));
            };
            let rooms = state.rooms.lock();
            let Some(from) = rooms.sub(conn, &room) else {
                return Ok(());
            };
            let _ = permit.send(|| {
                rooms.broadcast_except(
                    &room,
                    conn,
                    &RoomEvent::Nudged {
                        room: room.clone(),
                        from,
                        data,
                    },
                )
            });
        }
        // The hand-off of history to a joiner comes with its due.
        RoomRequest::HistoryKey { room, key } => {
            let answer = crate::handoffs::key_came(state, conn, who.user_id, &room, key).await?;
            if let Err(message) = answer {
                send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("history_key".into()),
                    message: message.into(),
                });
            }
        }
        RoomRequest::HistoryBundle {
            room,
            due,
            leaf: _,
            part,
            parts,
            data,
        } => {
            let Some(_permit) = db
                .send_permit(&room, user_id, session().as_deref(), None)
                .await?
            else {
                return Ok(paused(&room, "history_bundle"));
            };
            let answer =
                crate::handoffs::bundle(state, conn, &room, due, part, parts, &data).await?;
            if let Err(message) = answer {
                send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("history_bundle".into()),
                    message: message.into(),
                });
            }
        }
        RoomRequest::HistoryBundleBad { room, due } => {
            if let Err(message) = crate::handoffs::bad(state, conn, &room, due).await? {
                send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("history_bundle_bad".into()),
                    message: message.into(),
                });
            }
        }
        RoomRequest::Message {
            room,
            data,
            item,
            owner,
        } => {
            let owner = owner.filter(|o| o.len() == OWNER_LEN);
            // Each message is answered once, in the order they came:
            // with itself, numbered, or with a refusal for its room.
            let refuse = |room: String, message: &str| {
                send(RoomEvent::Error {
                    room: Some(room),
                    request: Some("message".into()),
                    message: message.into(),
                })
            };
            if !open(&room) {
                return Ok(refuse(room, "Open the conversation first."));
            }
            if data.len() > MAX_MESSAGE || item.data.len() > MAX_HISTORY_ITEM {
                return Ok(refuse(room, "That message is too long."));
            }
            if state.rooms.lock().listens_only(&room, conn) {
                return Ok(send(RoomEvent::ListenOnly { room }));
            }
            if !state.throttle.message(user_id) {
                return Ok(refuse(
                    room,
                    "You are sending messages too fast. Wait a minute.",
                ));
            }
            // Sealed in an epoch the group has left, as by a device that
            // has not taken in the last change yet: whoever that change
            // took out still holds that epoch's keys. The device seals
            // it again once it has.
            let epoch = db.room_epoch(&room).await?;
            if epoch.is_some_and(|epoch| item.epoch < epoch) {
                return Ok(refuse(room, hermod_proto::MESSAGE_EPOCH_LEFT));
            }
            let Some(permit) = db
                .send_permit(&room, user_id, session().as_deref(), Some(item.epoch))
                .await?
            else {
                return Ok(refuse(room, PAUSED));
            };
            let at = history::now();
            let retention = state
                .rooms
                .lock()
                .retention(&room)
                .unwrap_or(Retention::NONE);
            // Kept only for a room that exists, and within the sender's
            // limit; otherwise live only, with no number.
            let keep = retention.keeps_text()
                && epoch.is_some()
                && state.throttle.store(user_id, item.data.len());
            let seq = if keep {
                // The room lock is not held for a message, so the channel
                // may have moved away since it was checked: then it is not
                // kept there, nor sent on.
                let Some(seq) = db
                    .store_text(&room, owner.as_deref(), at, item.epoch, &item.data)
                    .await?
                else {
                    return Ok(refuse(room, "The channel moved. Open it again."));
                };
                db.prune_room(&room, retention, at).await?;
                seq
            } else {
                0
            };
            db.note_said(&room, at).await?;
            let kept = (seq != 0).then(|| hermod_proto::keys::item_hash(&item.data));
            let rooms = state.rooms.lock();
            if permit
                .send(|| {
                    // A follower keeps the history item, and passes the message
                    // on to its devices.
                    rooms.keep_for_followers(
                        &room,
                        at,
                        DeliveryItem::Message {
                            seq,
                            data: data.clone(),
                            item,
                        },
                    );
                    // The sender too: it learns the number its message got.
                    rooms.broadcast_all(
                        &room,
                        &RoomEvent::Message {
                            room: room.clone(),
                            seq,
                            at,
                            data,
                            kept,
                        },
                    );
                })
                .is_none()
            {
                drop(rooms);
                refuse(room, PAUSED);
            }
        }
        RoomRequest::History { room, after, limit } => {
            let Some(window) = person_window(state, conn, user_id, &room, false).await? else {
                return Ok(());
            };
            let limit = limit.clamp(1, MAX_HISTORY_BATCH);
            let (messages, more) = db.history(&room, after, limit, window).await?;
            send(RoomEvent::History {
                room,
                messages,
                more,
            });
        }
        RoomRequest::Missed { room, after } => {
            let Some(window) = person_window(state, conn, user_id, &room, true).await? else {
                return Ok(());
            };
            let (turns, more) = db.missed(&room, after, MAX_HISTORY_BATCH, window).await?;
            send(RoomEvent::Missed { room, turns, more });
        }
        RoomRequest::FetchTurn { room, seq } => {
            let Some(window) = person_window(state, conn, user_id, &room, true).await? else {
                return Ok(());
            };
            match db.turn(&room, seq, window).await? {
                Some(turn) => {
                    for part in crate::history::turn_answer(&room, &turn) {
                        send(part);
                    }
                }
                // Deleted meanwhile: the device stops showing it.
                None => send(RoomEvent::Removed { room, seq }),
            }
        }
        RoomRequest::Remove {
            room,
            seq,
            admin,
            token,
        } => {
            if !open(&room) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                }));
            }
            if !state.throttle.edit(user_id) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Too many deletions. Wait a minute.".into(),
                }));
            }
            // Staff on another server sign for the item itself, by its
            // hash: their server names it by number, and is not trusted
            // to name the one they meant.
            let by_admin = match admin {
                None => false,
                Some(sig) => {
                    let action = if by.remote {
                        db.item_sealed(&room, seq).await?.map(|sealed| {
                            hermod_proto::keys::remote_remove_action(
                                &hermod_proto::keys::item_hash(&sealed),
                            )
                        })
                    } else {
                        Some(format!("remove {seq}"))
                    };
                    action.is_some_and(|action| {
                        signer_level(state, by, &room, &action, &sig).is_some()
                    })
                }
            };
            let proves = |owner: &Option<Vec<u8>>| {
                use sha2::Digest;
                match (owner, &token) {
                    (Some(owner), Some(token)) => {
                        sha2::Sha256::digest(token).as_slice() == owner.as_slice()
                    }
                    _ => false,
                }
            };
            match db.owner(&room, seq).await? {
                None => return Ok(send(RoomEvent::Removed { room, seq })),
                Some(owner) if by_admin || proves(&owner) => {}
                Some(_) => {
                    return Ok(send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message: "Only the sender or channel staff can delete that message.".into(),
                    }));
                }
            }
            if db.remove_item(&room, seq).await? {
                state.rooms.lock().broadcast_all(
                    &room,
                    &RoomEvent::Removed {
                        room: room.clone(),
                        seq,
                    },
                );
            }
        }
        RoomRequest::MoveChannel {
            room,
            new_room,
            auth_key,
            name,
            policy,
            version,
            move_signature,
            epoch,
            data,
            signature,
            open: opens,
        } => {
            let err = |message: String| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("move_channel".into()),
                message,
            };
            if !open(&room) {
                return Ok(send(err("Open the conversation first.".into())));
            }
            if data.len() > MAX_MOVE_NOTE {
                return Ok(send(err(
                    "Something went wrong (that move note is too large). Try again.".into(),
                )));
            }
            if policy.policy.len() > MAX_POLICY_BYTES {
                return Ok(send(err("Those channel settings are too long.".into())));
            }
            // The new room's id is a hash of its auth key, as for Open.
            let kind = if name.is_some() {
                RoomKind::Public
            } else {
                RoomKind::Private
            };
            if !kind.matches(&auth_key, &new_room) {
                return Ok(send(err(
                    "Something went wrong (that key is not the new room's). Try again.".into(),
                )));
            }
            // Checked before both rooms are locked: one room twice would
            // wait on itself.
            if new_room == room {
                return Ok(send(err("That conversation already exists.".into())));
            }
            if !state.throttle.edit(user_id) {
                return Ok(send(err("Too many channel changes. Wait a minute.".into())));
            }
            // Opened to other servers, it stays open. Nothing else changes
            // how far a channel reaches.
            let was_local = db.channel_is_local(&room).await?;
            if opens && !was_local {
                return Ok(send(err(
                    "Other servers can reach this channel already.".into()
                )));
            }
            if opens && state.federation.is_none() {
                return Ok(send(err(NO_OTHER_SERVERS.into())));
            }
            if opens && who.local {
                return Ok(send(err(local_account_refusal(&state.config.domain))));
            }
            let reach = crate::db::reach_of(was_local && !opens);
            // A name is one of this server's names, and its own
            // accounts give them out, as with the public list. An
            // account of another server is refused before the name is
            // looked at: what it would be told of a name that is taken,
            // or that looks like one, would say which names channels on
            // this server only have.
            if who.remote && name.is_some() {
                return Ok(send(err(format!(
                    "Only an account of {} can make a channel public there.",
                    state.config.domain
                ))));
            }
            // Made public, its room must be the one its name gives.
            let name = match name {
                None => None,
                Some(name) => {
                    let name = match state
                        .config
                        .local_channel(&name)
                        .and_then(|n| crate::db::check_channel_name(&n))
                    {
                        Ok(name) => name,
                        Err(e) => {
                            return Ok(send(err(e)));
                        }
                    };
                    if hermod_proto::channel_room_id(&name, &state.config.domain, reach) != new_room
                    {
                        return Ok(send(err("Something went wrong (a public channel's room must be the one its name gives). Try again.".into())));
                    }
                    Some(name)
                }
            };
            // Both rooms, always in the same order, so two moves cannot
            // each hold one and wait for the other.
            let (first, second) = if room < new_room {
                (&room, &new_room)
            } else {
                (&new_room, &room)
            };
            let _first = state.room_locks.lock(first).await;
            let _second = state.room_locks.lock(second).await;
            let Some((old_name, Some(current))) = db.channel_by_room(&room).await? else {
                return Ok(send(err("This channel has no staff.".into())));
            };
            let Some(admins) = current.admins(None) else {
                return Ok(send(err("This channel has no staff.".into())));
            };
            // Made public or made invite-only, it is a channel of a kind
            // its mover must be allowed to make: moving one is not a way
            // around the owners' rule. One that keeps its kind moves as
            // before, as when someone is banned and it takes a new key.
            if old_name.is_some() != name.is_some() {
                let role = who.role(state).await?;
                let (makers, kind) = match name {
                    Some(_) => (state.settings().channels.public, "public"),
                    None => (state.settings().channels.private, "invite-only"),
                };
                if !makers.allow(role) {
                    return Ok(send(err(makers_refusal(makers, kind))));
                }
            }
            // An account the staff keep out of public channels makes
            // none, and makes none of the one it has either.
            if name.is_some() && old_name.is_none() && db.is_restricted(user_id).await? {
                return Ok(send(err(crate::actions::restricted_words(
                    &state.config.domain,
                ))));
            }
            // The rules for the new room, signed by one of the admins:
            // the same admin signs the request and the move itself.
            let Some(rules) = policy.as_signed(&admins.roster.admins, admins.roster.index) else {
                return Ok(send(err(RULES_REFUSED.into())));
            };
            if let Some(message) = unfit(&rules, &state.config.domain, reach) {
                return Ok(send(err(message.into())));
            }
            if opens && let Some(message) = local_on_staff(state, &admins.roster.admins).await? {
                return Ok(send(err(message)));
            }
            // As with rules set in place: they keep out nobody of the
            // signer's rank or above whom the channel's rules let in.
            let before = server_rules(&current, &room);
            if bans_a_peer(&admins.roster.admins, &policy.by, before.as_ref(), &rules) {
                return Ok(send(err(BAN_REFUSED.into())));
            }
            let key = policy.by.clone();
            // A move of an invite-only channel to a new key, which
            // keeps it as it is, is an admin's or an owner's: after a
            // ban, or when a guest pass ended. Any move with a public
            // name in it is an owner's: one that makes the channel
            // public or invite-only, one that opens it to other
            // servers, and one from a public room to another, which
            // gives the channel another name and frees the one it had.
            let (least, refusal) = if opens || old_name.is_some() || name.is_some() {
                (Level::Owner, "Only a channel Owner can do that.")
            } else {
                (Level::Admin, KEY_MOVE_REFUSED)
            };
            let signer = admins.roster.admin(&key).filter(|a| a.level >= least);
            let Some(signer) = signer else {
                return Ok(send(err(refusal.into())));
            };
            if !by.signed(
                state,
                signer,
                &room,
                &format!("move {new_room}"),
                &signature,
            ) {
                return Ok(send(err(refusal.into())));
            }
            if rules.version != version
                || !hermod_proto::keys::verify(
                    &key,
                    &hermod_proto::keys::channel_move_message(&room, &new_room, version),
                    &move_signature,
                )
            {
                return Ok(send(err("Something went wrong (that move is not signed by the Admin who signed its rules). Try again.".into())));
            }
            if rules.room != new_room {
                return Ok(send(err("Those rules are for another channel.".into())));
            }
            if rules.version <= policy_version(&current) {
                return Ok(send(
                    err("Those rules are older than the channel's.".into()),
                ));
            }
            if rules.private != name.is_none() {
                return Ok(send(err(if rules.private {
                    "A public channel cannot be invite-only.".into()
                } else {
                    "A channel without a public name must be invite-only.".into()
                })));
            }
            // The chain of rosters goes along: it names the room the
            // channel was made in, not the one it is in.
            let moved = ChannelState {
                rosters: current.rosters.clone(),
                policy: Some(policy),
                inheritance: current.inheritance.clone(),
            };
            let took_over = match db
                .move_channel(&crate::db::ChannelMove {
                    room: &room,
                    new_room: &new_room,
                    name: name.as_deref(),
                    state: &moved,
                    open: opens,
                    domain: &state.config.domain,
                    epoch,
                    data: &data,
                    version,
                    signature: &move_signature,
                    per_account: state.settings().channels.per_account,
                    private_per_account: state.settings().channels.private_per_account,
                })
                .await?
            {
                Ok(took_over) => took_over,
                Err(message) => return Ok(send(err(message))),
            };
            if !took_over && db.room_is_local(&new_room).await? {
                shut_to_other_servers(state, &new_room).await?;
            }
            // The memberships went along. Whoever the new rules keep
            // out is no member, and holds none of the channel's places.
            if !rules.banned.is_empty() || !rules.servers.is_empty() {
                db.forget_members(&new_room, &state.config.domain, &|address| {
                    rules.allows(address)
                })
                .await?;
            }
            {
                let mut rooms = state.rooms.lock();
                // Anyone still in the room it takes over had it as a moved
                // room, or as someone else's: they open it again as the
                // channel's.
                if took_over {
                    rooms.closed(&new_room);
                }
                rooms.channel_moved(
                    &room,
                    &RoomEvent::Moved {
                        room: room.clone(),
                        new_room: new_room.clone(),
                        version,
                        signature: move_signature,
                        epoch,
                        data,
                    },
                );
            }
            channel_changed(state, &new_room, moved);
        }
        RoomRequest::CloseChannel { room, signature } => {
            let err = |message: &str| RoomEvent::Error {
                room: Some(room.clone()),
                request: Some("close_channel".into()),
                message: message.into(),
            };
            if !open(&room) {
                return Ok(send(err("Open the conversation first.")));
            }
            if signer_level(state, by, &room, "close", &signature) != Some(Level::Owner) {
                return Ok(send(err("Only a channel Owner can delete it.")));
            }
            if !close_channel(state, &room).await? {
                return Ok(send(err("This is not a channel.")));
            }
            tracing::info!("a channel was closed by its owner");
        }
        RoomRequest::SetRetention { room, retention } => {
            if !open(&room) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Open the conversation first.".into(),
                }));
            }
            if !state.throttle.edit(user_id) {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Too many history setting changes. Wait a minute.".into(),
                }));
            }
            // The same lock as Open, so an Open that read the setting
            // before this change cannot put the old one back after it.
            let _writing = state.room_locks.lock(&room).await;
            if is_channel_room(db, &room).await? {
                return Ok(send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "A channel's history setting is part of its rules, set by its Owners and Admins.".into(),
                }));
            }
            db.set_room_retention(&room, user_id, retention).await?;
            let now = history::retention(state, &room, None).await?;
            db.prune_room(&room, now, history::now()).await?;
            state.rooms.lock().set_retention(&room, now, false);
        }
    }
    Ok(())
}

/// What of a room's stored history this connection may be given: the
/// room's setting lowered by the person's own, for text or for voice.
/// `None` (and the connection told) if it may not ask now.
async fn person_window(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
    room: &str,
    voice: bool,
) -> anyhow::Result<Option<Window>> {
    let send = |event: RoomEvent| state.rooms.lock().send(conn, &event);
    let retention = {
        let rooms = state.rooms.lock();
        rooms.retention(room).filter(|_| rooms.is_open(conn, room))
    };
    let Some(retention) = retention else {
        send(RoomEvent::Error {
            room: None,
            request: None,
            message: "Open the conversation first.".into(),
        });
        return Ok(None);
    };
    if !state.throttle.history(user_id) {
        send(RoomEvent::Error {
            room: None,
            request: None,
            message: "Too many history requests. Wait a minute.".into(),
        });
        return Ok(None);
    }
    let keep = history::person(retention, state.db.keep(user_id).await?);
    let now = history::now();
    Ok(Some(if voice {
        Window::voice(keep, now)
    } else {
        Window::text(keep, now)
    }))
}

/// What an account is told that the staff keep out of `room`, or that
/// may not be in it, asked once the account has the room open: the
/// channel is suspended, the account is kept out of it or of public
/// channels, or the account is local to this server and other servers
/// reach the room.
async fn kept_out_since(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
    room: &str,
    is_channel: bool,
    public: bool,
) -> anyhow::Result<Option<RoomEvent>> {
    let db = &state.db;
    let server = || state.config.domain.clone();
    let room = room.to_string();
    if user_id > 0
        && db.local_account(user_id).await?.0
        && ((is_channel && !db.room_is_local(&room).await?)
            || !db.room_followers(&room).await?.is_empty())
    {
        return Ok(Some(RoomEvent::Unreachable {
            room,
            hub: server(),
            problem: LookupProblem::LocalAccount,
        }));
    }
    if !is_channel {
        return Ok(None);
    }
    if db.channel_suspended(&room).await? {
        return Ok(Some(RoomEvent::ChannelSuspended {
            room,
            server: server(),
        }));
    }
    let account = state.rooms.lock().account(conn);
    if db.joins_locked(&room).await? && !continuing(state, conn, user_id, &room).await? {
        return Ok(Some(RoomEvent::Error {
            room: Some(room),
            request: Some("open".into()),
            message: "New joins are locked for this channel.".into(),
        }));
    }
    let restricted = public
        && if user_id > 0 {
            db.is_restricted(user_id).await?
        } else {
            db.is_restricted_remote(&account).await?
        };
    Ok(restricted.then(|| RoomEvent::Restricted {
        room,
        server: server(),
    }))
}

/// The room of a request refused in a room a channel moved away from, and
/// whether it changes the group (refused with `Rejected`, which the device
/// waits for, rather than an error).
fn refused_if_moved(request: &RoomRequest) -> Option<(&str, bool)> {
    use RoomRequest as R;
    Some(match request {
        R::Create { room, .. } | R::Commit { room, .. } => (room, true),
        R::SetWelcome { room, .. }
        | R::Post { room, .. }
        | R::TalkStart { room, .. }
        | R::Kick { room, .. }
        | R::SetPolicy { room, .. }
        | R::SetAdmins { room, .. }
        | R::MoveChannel { room, .. }
        | R::Watch { room, .. }
        | R::Nudge { room, .. }
        | R::Seen { room, .. }
        | R::Message { room, .. }
        | R::Remove { room, .. }
        | R::Close { room }
        | R::CloseChannel { room, .. }
        | R::SetRetention { room, .. } => (room, false),
        _ => return None,
    })
}

/// The version of a channel's current rules, 0 if it has none.
fn policy_version(channel: &ChannelState) -> u64 {
    channel
        .policy
        .as_ref()
        .and_then(|p| serde_json::from_slice::<hermod_proto::moderation::Policy>(&p.policy).ok())
        .map_or(0, |p| p.version)
}

/// Whether `room` is a channel's room: one in the directory, or an
/// invite-only one.
async fn is_channel_room(db: &crate::Db, room: &str) -> anyhow::Result<bool> {
    Ok(db.channel_by_room(room).await?.is_some())
}

/// Said to a request about the public list for a room that cannot be
/// on it: one the connection has not open, or no invite-only channel.
const LIST_NOT_HERE: &str = "Only an invite-only channel you have open can be on the public list.";

/// How many channels of the public list are read at a time.
const LIST_PAGE: u32 = 200;

/// The server's public list as `origin` may see it, another server's
/// domain, or as this server's own accounts do: the channels, and
/// whether there are more than fit. A channel that takes nobody from
/// `origin`, by its rules or by the operator's list, is left out, as a
/// lookup of it answers that there is none.
pub(crate) async fn public_list_for(
    state: &AppState,
    origin: Option<&str>,
) -> anyhow::Result<(Vec<hermod_proto::ListedChannel>, bool)> {
    let lists = match origin {
        Some(_) => state.db.channel_server_lists().await?,
        None => Vec::new(),
    };
    let mut channels = Vec::new();
    // Read a page at a time: the list is cut at what one answer holds,
    // and a server with many channels is not read whole for each asker.
    let mut after = 0;
    loop {
        let page = state.db.public_list(after, LIST_PAGE).await?;
        let last = page.len() < LIST_PAGE as usize;
        after += page.len() as u32;
        for listed in page {
            let rules = listed
                .state
                .as_ref()
                .and_then(|c| server_rules(c, &listed.room));
            // Another server is told nothing of a channel that lives on
            // this one only.
            if origin.is_some() && listed.local {
                continue;
            }
            if let Some(origin) = origin {
                let mut own = lists
                    .iter()
                    .filter(|(room, _)| *room == listed.room)
                    .map(|(_, domain)| domain)
                    .peekable();
                let off_list =
                    own.peek().is_some() && !own.any(|domain| domain.eq_ignore_ascii_case(origin));
                if off_list || rules.as_ref().is_some_and(|r| !r.takes_server(origin)) {
                    continue;
                }
            }
            if channels.len() == hermod_proto::MOST_LISTED_CHANNELS {
                return Ok((channels, true));
            }
            channels.push(hermod_proto::ListedChannel {
                requests: listed.invite_only && !rules.is_some_and(|r| r.no_join_requests),
                name: listed.name,
                description: listed.description,
                invite_only: listed.invite_only,
                local: listed.local,
            });
        }
        if last {
            break;
        }
    }
    Ok((channels, false))
}

/// Takes the request of the account at `address` to join the listed
/// invite-only channel `name` of this server. `user_id` is the
/// account's, if it is one of this server's; `origin` its server's
/// domain, if it is not.
pub(crate) async fn ask_here(
    state: &AppState,
    address: &str,
    user_id: Option<i64>,
    origin: Option<&str>,
    name: &str,
    token: &hermod_proto::RequestToken,
) -> anyhow::Result<hermod_proto::AskResult> {
    use hermod_proto::AskResult;
    let db = &state.db;
    let Some((room, _)) = db.listed_room(name, &state.config.domain).await? else {
        // For someone of another server, a channel on this server only
        // is not listed either. The same is looked up here as for one,
        // so that the answer takes as long.
        if let Some(origin) = origin {
            let room = hermod_proto::channel_room_id(name, &state.config.domain, Reach::Local);
            db.channel_by_room(&room).await?;
            db.channel_suspended(&room).await?;
            db.channel_takes(&room, origin).await?;
        }
        return Ok(AskResult::NotListed);
    };
    let Some((None, channel)) = db.channel_by_room(&room).await? else {
        return Ok(AskResult::NotListed);
    };
    if db.channel_suspended(&room).await? {
        return Ok(AskResult::NotListed);
    }
    let rules = channel
        .as_ref()
        .and_then(|c| server_rules(c, &room))
        .unwrap_or_default();
    // A channel that takes nobody from the asker's server is, to that
    // server, not there.
    if let Some(origin) = origin
        && (!rules.takes_server(origin) || !db.channel_takes(&room, origin).await?)
    {
        return Ok(AskResult::NotListed);
    }
    if rules.no_join_requests {
        return Ok(AskResult::Closed);
    }
    let member = match user_id {
        Some(user_id) => db.is_member(&room, user_id).await?,
        None => db.is_remote_member(&room, address).await?,
    };
    if member {
        return Ok(AskResult::Member);
    }
    // Someone the channel banned is answered like anyone: the request
    // is kept, so that asking again is answered as it is for others,
    // and the channel's admins are never shown it. Whoever is banned is
    // not told here.
    let token_before = db.request_token(&room, address).await?;
    let result = db
        .ask_to_join(
            &room,
            address,
            history::now(),
            &state.config.domain,
            token,
            &|from| rules.allows(from),
        )
        .await?;
    // A request that waits may have a new token, from another of the
    // asker's devices: its admins are told again, so that their devices
    // answer with the one that is kept.
    let new_token = result == AskResult::Waiting && token_before.as_ref() != Some(token);
    if (result == AskResult::Sent || new_token) && rules.allows(address) {
        tell_admins_of_requests(state, &room).await?;
    }
    Ok(result)
}

/// The requests to join the channel in `room` that wait and that its
/// admins are shown: not those of accounts its rules ban.
async fn shown_requests(
    state: &AppState,
    room: &str,
) -> anyhow::Result<Vec<hermod_proto::JoinRequest>> {
    let rules = state
        .db
        .channel_by_room(room)
        .await?
        .and_then(|(_, channel)| channel)
        .and_then(|c| server_rules(&c, room));
    let mut waiting = state.db.join_requests(room, history::now()).await?;
    waiting.retain(|request| rules.as_ref().is_none_or(|r| r.allows(&request.from)));
    Ok(waiting)
}

/// Tells the channel's admins and owners who have `room` open which
/// requests to join it wait now.
async fn tell_admins_of_requests(state: &AppState, room: &str) -> anyhow::Result<()> {
    let waiting = shown_requests(state, room).await?;
    state.rooms.lock().send_to_staff(
        room,
        Level::Admin,
        &RoomEvent::JoinRequests {
            room: room.to_string(),
            waiting,
        },
    );
    Ok(())
}

/// Said to a request about join tickets for a room that has none: one
/// the connection has not open, or that is no invite-only channel.
const TICKETS_NOT_HERE: &str =
    "Invite links with a limit are for an invite-only channel you have open.";

/// The rules of the invite-only channel in `room`, which `conn` has
/// open: what a request about its join tickets goes by. None if the
/// connection has not opened the room or it is no invite-only channel.
async fn ticket_rules(
    state: &AppState,
    conn: RoomConnId,
    room: &str,
) -> anyhow::Result<Option<hermod_proto::moderation::Policy>> {
    if !state.rooms.lock().is_open(conn, room) {
        return Ok(None);
    }
    Ok(match state.db.channel_by_room(room).await? {
        Some((None, channel)) => Some(
            channel
                .and_then(|c| server_rules(&c, room))
                .unwrap_or_default(),
        ),
        _ => None,
    })
}

/// A channel's rules as the server holds them. It takes the chain of
/// rosters it kept as it stands: it checked every roster itself as it came
/// ([`ChannelState::extend`]).
pub(crate) fn server_rules(
    c: &ChannelState,
    room: &str,
) -> Option<hermod_proto::moderation::Policy> {
    c.rules_for(room, None)
}

/// A new channel's state from its first roster, if it is one for `room`
/// and not too long.
fn first_state(
    room: &str,
    roster: hermod_proto::moderation::SignedRoster,
    rules: Option<hermod_proto::moderation::SignedPolicy>,
    private: bool,
    domain: &str,
    reach: Reach,
) -> Option<ChannelState> {
    if roster.roster.len() > MAX_ROSTER
        || rules
            .as_ref()
            .is_some_and(|r| r.policy.len() > MAX_POLICY_BYTES || !fit(r, domain, reach))
    {
        return None;
    }
    let state = ChannelState::start_with(room, roster, rules, private)?;
    state.admins_at(None, domain, private)?;
    Some(state)
}

/// The staff and the staff's longest turn in a channel's state.
fn channel_rules(room: &str, channel: &Option<ChannelState>) -> (Vec<Admin>, Option<Duration>) {
    let Some(c) = channel else {
        return (Vec::new(), None);
    };
    let limit = server_rules(c, room)
        .filter(|p| p.talk_limit > 0)
        .map(|p| Duration::from_secs(p.talk_limit.into()));
    let admins = c.admins(None).map(|a| a.roster.admins).unwrap_or_default();
    (admins, limit)
}

/// The Listeners a channel's rules list, as the server holds them.
/// The highest voice quality a channel's rules allow, if they set a
/// range: its highest, or its lowest where the range is upside down,
/// as the apps keep to it ([`hermod_proto::moderation::QualityRange::keep`]).
fn rule_quality(room: &str, channel: &Option<ChannelState>) -> Option<VoiceQuality> {
    channel
        .as_ref()
        .and_then(|c| server_rules(c, room))
        .and_then(|p| p.quality)
        .map(|range| range.keep(VoiceQuality::High))
}

fn rule_listeners(room: &str, channel: &Option<ChannelState>) -> Vec<String> {
    channel
        .as_ref()
        .and_then(|c| server_rules(c, room))
        .map(|p| p.listeners)
        .unwrap_or_default()
}

/// How one talk's sound passed through the server, for one line in the
/// log when the talk ends. It holds counts and times only: nothing of
/// who talked, where, or what was said.
#[derive(Default)]
struct VoiceTiming {
    /// Packets handed on, and their sealed bytes.
    packets: u64,
    bytes: u64,
    /// Packets dropped for being more than the highest voice quality
    /// sends.
    dropped: u64,
    /// From a packet being read off the talker's connection to its
    /// being handed to every listener's connection: all of them
    /// together, and the longest.
    held: Duration,
    longest: Duration,
    /// When the last packet was read, and the longest wait between two.
    last: Option<Instant>,
    gap: Duration,
}

impl VoiceTiming {
    fn passed(&mut self, read: Instant, bytes: usize) {
        let held = read.elapsed();
        self.packets += 1;
        self.bytes += bytes as u64;
        self.held += held;
        self.longest = self.longest.max(held);
        if let Some(last) = self.last.replace(read) {
            self.gap = self.gap.max(read.saturating_duration_since(last));
        }
    }

    /// One line at debug, under a target of its own, so that it can be
    /// turned on alone: `RUST_LOG=info,hermod_server::voice_timing=debug`.
    fn log(self, stream: u32) {
        if self.packets + self.dropped == 0 {
            return;
        }
        let mean = self.held.as_micros() / u128::from(self.packets.max(1));
        tracing::debug!(
            target: "hermod_server::voice_timing",
            stream,
            packets = self.packets,
            dropped = self.dropped,
            bytes = self.bytes,
            mean_us = mean as u64,
            longest_us = self.longest.as_micros() as u64,
            longest_gap_ms = self.gap.as_millis() as u64,
            "a talk's sound, from read to handed on"
        );
    }
}

/// The longest turn in seconds, given the admins' limit.
fn effective_limit(state: &AppState, limit: Option<Duration>) -> u32 {
    let max = state.max_talk();
    limit.map_or(max, |l| l.min(max)).as_secs() as u32
}

/// The identity key that the account of connection `conn` publishes:
/// from this server's own directory, or for an account of another
/// server from that server, as any lookup. None if it publishes none or
/// cannot be asked now.
async fn published_key(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
) -> anyhow::Result<Option<Vec<u8>>> {
    if user_id > 0 {
        return Ok(state.db.identity(user_id).await?.map(|i| i.identity_key));
    }
    let account = state.rooms.lock().account(conn);
    let (name, Some(domain)) = hermod_proto::split_address(&account) else {
        return Ok(None);
    };
    let Some(federation) = &state.federation else {
        return Ok(None);
    };
    Ok(federation
        .lookup(name, domain, false)
        .await
        .ok()
        .and_then(|entry| entry.identity)
        .map(|i| i.identity_key))
}

/// A ticket awaiting use, or an entry in the capacity count, never
/// establishes a continuing place. Recheck both signatures and terms.
async fn continuing(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
    room: &str,
) -> anyhow::Result<bool> {
    let Some(key) = published_key(state, conn, user_id).await? else {
        return Ok(false);
    };
    let account = state.rooms.lock().account(conn);
    let Some((_, Some(channel))) = state.db.channel_by_room(room).await? else {
        return Ok(false);
    };
    let Some(admins) = channel.admins(None) else {
        return Ok(false);
    };
    if channel.policy.is_some()
        && !channel
            .rules_for(room, None)
            .is_some_and(|p| p.allows(&account))
    {
        return Ok(false);
    }
    if admins.roster.admin(&key).is_some_and(|staff| {
        staff.level == Level::Owner && hermod_proto::same_address(&staff.address, &account)
    }) {
        return Ok(true);
    }
    let Some((accept, Some(ticket))) = state.db.join_of(room, user_id).await? else {
        return Ok(false);
    };
    Ok(hermod_proto::same_address(&accept.address, &account)
        && accept.holds(room, &key)
        && (!accept.is_guest() || accept.until() > history::now() as u64)
        && ticket.taken_with(room, &accept)
        && admins.roster.admins.iter().any(|a| {
            hermod_proto::same_address(&a.address, &ticket.by) && ticket.holds(room, &a.key)
        }))
}

/// Whether `accept` is the signature of the account at `account` for
/// joining `room` with the ticket it names: with what that ticket
/// makes of its holder, signed just now by the key the account
/// publishes.
fn join_signed(
    accept: &hermod_proto::JoinAccept,
    key: Option<&[u8]>,
    (room, account): (&str, &str),
    pass: crate::db::TicketPass,
    now: u64,
) -> bool {
    hermod_proto::same_address(&accept.address, account)
        && accept.seconds == pass.guest.unwrap_or(0)
        && accept.listener == pass.listener
        && accept.at.abs_diff(now) <= hermod_proto::GUEST_ACCEPT_SKEW
        && key.is_some_and(|key| accept.holds(room, key))
}

/// The level of the one of the channel's staff whose identity key made
/// `signature`, for `action` on this connection; None if it is nobody's
/// on its staff.
/// The level on `room`'s staff of whoever signed `action`, if it is an
/// action of `kind` for this room, signed lately, with a key on the
/// staff's newest list. An action is portable: it counts from whichever
/// connection brings it, so that a follower can pass it on and members
/// can check it, and it is bound to its room, its group's epoch and its
/// time instead of a connection.
fn action_level(
    state: &AppState,
    room: &str,
    action: &SignedChannelAction,
    kind: ActionKind,
) -> Option<Level> {
    let signed = action.open(room)?;
    let now = u64::try_from(history::now()).unwrap_or(0);
    if signed.kind != kind || signed.at.abs_diff(now) > ACTION_SKEW_SECONDS {
        return None;
    }
    state
        .rooms
        .lock()
        .admins(room)
        .iter()
        .filter(|a| a.key == action.by)
        .map(|a| a.level)
        .max()
}

fn signer_level(
    state: &AppState,
    by: Signer<'_>,
    room: &str,
    action: &str,
    signature: &[u8],
) -> Option<Level> {
    let admins = state.rooms.lock().admins(room);
    admins
        .iter()
        .filter(|a| by.signed(state, a, room, action, signature))
        .map(|a| a.level)
        .max()
}

/// The connection a channel's staff signed something on.
#[derive(Clone, Copy)]
struct Signer<'a> {
    conn: RoomConnId,
    /// What the connection's server gave it to sign with.
    challenge: &'a [u8],
    /// The connection is a device's on another server.
    remote: bool,
}

impl Signer<'_> {
    /// Whether `signature` is `admin`'s, for `action` in `room` on this
    /// connection. From a device on another server it is the time and
    /// the signature ([`hermod_proto::keys::remote_admin_field`]),
    /// and counts only if it was made for this server, by the account
    /// the connection is of, just now, and has not been seen before:
    /// that server passes it on, and is not trusted to.
    fn signed(
        self,
        state: &AppState,
        admin: &Admin,
        room: &str,
        action: &str,
        signature: &[u8],
    ) -> bool {
        use hermod_proto::keys;
        if !self.remote {
            return signed_by(&admin.key, self.challenge, room, action, signature);
        }
        let Some(federation) = &state.federation else {
            return false;
        };
        let Some((at, signed)) = keys::split_remote_admin_field(signature) else {
            return false;
        };
        let now = u64::try_from(history::now()).unwrap_or(0);
        let account = state.rooms.lock().account(self.conn);
        let message = keys::remote_channel_admin_message(
            self.challenge,
            room,
            &state.config.domain,
            &account,
            at,
            action,
        );
        at.abs_diff(now) <= REMOTE_PROOF_SECONDS
            && hermod_proto::same_address(&admin.address, &account)
            && keys::verify(&admin.key, &message, signed)
            && federation.fresh_proof(signature, at)
    }
}

/// Said to whoever opens a room without its key, and to an account of
/// another server about a room that is not there for it.
const NO_ACCESS: &str = "You do not have access to that conversation.";

/// Said when rules list as a Listener something that is no mark, or too
/// many.
const LISTENERS_NOT_WHOLE: &str =
    "A channel's rules list at most 1,000 Listeners, each as a mark of 22 characters.";

/// Said when rules ban something that is not a whole address or a whole
/// server.
const BANS_NOT_WHOLE: &str =
    "A ban names a whole address, like kim@example.org, or a whole server, like @example.org.";

/// Said when rules list something that is not a server's domain, or too
/// many servers.
const SERVERS_NOT_DOMAINS: &str =
    "A channel's list of servers names up to 64 domains, like example.org.";

/// Said when rules list servers and leave out the one the channel is on.
const SERVERS_WITHOUT_OURS: &str =
    "A channel's list of servers names the server the channel is on too.";

/// Said to someone on another server that the operator's list for a
/// channel leaves out.
pub(crate) const NOT_FROM_YOUR_SERVER: &str = "This channel does not take people from your server.";

/// What is wrong with rules for a channel on this server, of domain
/// `domain`, whoever signed them: a ban that is not a whole address or a
/// whole server, or a list of servers that is not domains or leaves this
/// server out.
///
/// Rules that name one server as the only one the channel lives on are
/// for a channel that does, on this server, and such a channel has no
/// other rules.
fn unfit(
    rules: &hermod_proto::moderation::Policy,
    domain: &str,
    reach: Reach,
) -> Option<&'static str> {
    if let Some(own) = &rules.local_to
        && (reach == Reach::Federated || !own.trim().eq_ignore_ascii_case(domain))
    {
        return Some(if reach == Reach::Federated {
            RULES_FOR_ONE_SERVER
        } else {
            RULES_FOR_ANOTHER_SERVER
        });
    }
    if rules.local_to.is_none() && reach == Reach::Local {
        return Some(RULES_FOR_MANY_SERVERS);
    }
    if !rules.bans_are_whole() {
        Some(BANS_NOT_WHOLE)
    } else if !rules.listeners_are_whole() {
        Some(LISTENERS_NOT_WHOLE)
    } else if !rules.servers_are_domains() {
        Some(SERVERS_NOT_DOMAINS)
    } else if !rules.servers.is_empty()
        && !rules
            .servers
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(domain))
    {
        Some(SERVERS_WITHOUT_OURS)
    } else {
        None
    }
}

/// Whether signed rules, checked or not, are ones a channel on this
/// server can have ([`unfit`]).
fn fit(policy: &hermod_proto::moderation::SignedPolicy, domain: &str, reach: Reach) -> bool {
    serde_json::from_slice::<hermod_proto::moderation::Policy>(&policy.policy)
        .is_ok_and(|p| unfit(&p, domain, reach).is_none())
}

/// Said when a channel for other servers is asked of a server that
/// talks to none.
const NO_OTHER_SERVERS: &str =
    "This server does not talk to other servers, so its channels live on it only.";
const RULES_FOR_ONE_SERVER: &str =
    "Those rules are for a channel on one server only, and other servers can reach this one.";
const RULES_FOR_MANY_SERVERS: &str =
    "Those rules do not say that the channel lives on this server only, and it does.";
const RULES_FOR_ANOTHER_SERVER: &str =
    "Those rules name another server as the only one the channel lives on.";

/// Stops following `room` for each server its new rules no longer take
/// people from, by their list of servers or by a ban of the whole
/// server. Its people were put out already ([`Rooms::rule_out`]).
async fn drop_untaken(
    state: &AppState,
    room: &str,
    rules: &hermod_proto::moderation::Policy,
) -> anyhow::Result<()> {
    if state.federation.is_none() {
        return Ok(());
    }
    for domain in state.db.room_followers(room).await? {
        if !rules.takes_server(&domain) {
            state.rooms.lock().stop_following(room, &domain);
        }
    }
    Ok(())
}

/// Stops following the channel in `room` for each server that has
/// nobody left who may be in it: every account of that server that
/// opened the channel is banned by its rules, cut off by this server's
/// operator or, for a
/// public channel, kept out of public channels by them. Such a server
/// would go on being sent what the channel keeps, encrypted, and when,
/// for nobody. What waited for it of the room is dropped, and it is
/// told to delete what it kept. A server whose people may still come
/// follows the room again when one of them opens it.
///
/// The caller holds the room's lock, so that nobody is opening the
/// room meanwhile.
pub(crate) async fn drop_emptied(state: &AppState, room: &str) -> anyhow::Result<()> {
    let Some(federation) = &state.federation else {
        return Ok(());
    };
    let db = &state.db;
    let followers = db.room_followers(room).await?;
    if followers.is_empty() {
        return Ok(());
    }
    // Only a channel has rules and members to go by.
    let Some((name, channel)) = db.channel_by_room(room).await? else {
        return Ok(());
    };
    let rules = channel.as_ref().and_then(|c| server_rules(c, room));
    let public = name.is_some();
    // Those who opened it lately, and those in it now: someone the
    // operator cut off a moment ago may not have been put out yet.
    let mut members = db.remote_members_of(room).await?;
    members.extend(state.rooms.lock().remote_accounts_in(room));
    let mut stays = std::collections::HashSet::new();
    for address in members {
        let Some(domain) = hermod_proto::split_address(&address).1 else {
            continue;
        };
        let domain = domain.to_lowercase();
        if stays.contains(&domain) {
            continue;
        }
        let out = rules.as_ref().is_some_and(|r| !r.allows(&address))
            || federation.blocks_account(&address)
            || (public && db.is_restricted_remote(&address).await?);
        if !out {
            stays.insert(domain);
        }
    }
    for domain in followers {
        if !stays.contains(&domain) {
            state.rooms.lock().stop_following(room, &domain);
        }
    }
    Ok(())
}

/// Whether `account` is on the staff of the channel found for a room.
fn on_staff(found: &Option<(Option<String>, Option<ChannelState>)>, account: &str) -> bool {
    found
        .as_ref()
        .and_then(|(_, c)| c.as_ref())
        .and_then(|c| c.admins(None))
        .is_some_and(|a| {
            a.roster
                .admins
                .iter()
                .any(|a| hermod_proto::same_address(&a.address, account))
        })
}

/// `room` has just become the room of a channel on this server only.
/// Another server may have opened the room before, while nothing was
/// in it: a room's id follows from a public channel's name, so it can
/// be opened ahead of the channel. Such a server would go on being
/// sent what the channel keeps, and its accounts would stay in the
/// room. The room is closed for whoever has it open, and no server
/// follows it. This server's own accounts open it again.
///
/// The caller holds the room's lock.
async fn shut_to_other_servers(state: &AppState, room: &str) -> anyhow::Result<()> {
    let followed = !state.db.room_followers(room).await?.is_empty();
    state.db.unfollow_room(room).await?;
    {
        let mut rooms = state.rooms.lock();
        if followed || !rooms.remote_accounts_in(room).is_empty() {
            rooms.closed(room);
        }
    }
    Ok(())
}

/// [`drop_emptied`] for a caller that does not hold the room's lock.
pub(crate) async fn drop_emptied_alone(state: &AppState, room: &str) -> anyhow::Result<()> {
    let _writing = state.room_locks.lock(room).await;
    drop_emptied(state, room).await
}

/// Whether rules `new`, signed with the key `by`, keep out someone on
/// the staff `admins` whom the rules before them let in, and who is
/// not below the signer: by a ban of the account or of its server, or
/// by a list of servers. Nobody bans one of the staff of their own
/// rank or above.
///
/// Only what the new rules change counts. Rules are signed whole, so
/// rules that go on keeping out someone who was kept out before, when
/// they had a lower rank or none, are signed again by whoever changes
/// anything else. Those who verify the rules later, with no rules
/// before them to compare, hold them only to keeping out nobody above
/// their signer ([`hermod_proto::moderation::SignedPolicy::open`]).
fn bans_a_peer(
    admins: &[Admin],
    by: &[u8],
    old: Option<&hermod_proto::moderation::Policy>,
    new: &hermod_proto::moderation::Policy,
) -> bool {
    let Some(signer) = admins.iter().find(|a| a.key == by) else {
        return false;
    };
    admins.iter().any(|a| {
        a.level >= signer.level
            && !hermod_proto::same_address(&a.address, &signer.address)
            && !new.allows(&a.address)
            && old.is_none_or(|old| old.allows(&a.address))
    })
}

/// What one of a channel's staff is told who tries to put out someone
/// of their own rank or above.
const KICK_REFUSED: &str =
    "You cannot kick someone with the same or a higher role in this channel.";

/// What one is told who tries to ban someone of their own rank or
/// above.
const BAN_REFUSED: &str = "You cannot ban someone with the same or a higher role in this channel.";

/// What whoever asks for a move to a new key is told who is neither an
/// admin nor an owner of the channel.
const KEY_MOVE_REFUSED: &str = "Only the channel's Admins and Owners can change its key.";

/// What someone is told when the rules they sent do not hold.
const RULES_REFUSED: &str = "Those rules are not signed by one of the channel's Admins or Owners, or they keep out someone with a higher role than the signer.";

/// Who may make a kind of channel, as said to someone who may not.
fn makers_refusal(makers: hermod_proto::ChannelMakers, kind: &str) -> String {
    match makers {
        hermod_proto::ChannelMakers::Nobody => {
            format!("Nobody can create {kind} channels on this server.")
        }
        hermod_proto::ChannelMakers::Admins => {
            format!("Only the server's Admins and Owners can create {kind} channels here.")
        }
        _ => format!("Only server staff can create {kind} channels here."),
    }
}

/// Why `next` cannot follow the channel's newest roster when it is the
/// next in its chain but its signer may not make that change; None
/// otherwise (it may be fine, or simply out of date).
fn roster_refused(
    current: &ChannelState,
    next: &hermod_proto::moderation::SignedRoster,
) -> Option<&'static str> {
    let now = current.admins(None)?.roster;
    let roster = serde_json::from_slice::<hermod_proto::moderation::Roster>(&next.roster).ok()?;
    if roster.index != now.index + 1 {
        return None;
    }
    let signer = now.admin(&next.by)?;
    match signer.level {
        Level::Moderator => Some("A channel's Moderators cannot change its staff."),
        Level::Admin if !now.may_become(&roster, Level::Admin) => Some(
            "A channel's Admins can only add, remove or change its Moderators. Its Owners change the rest.",
        ),
        _ if !roster.admins.iter().any(|a| a.level == Level::Owner) => {
            Some("A channel must keep at least one Owner.")
        }
        _ if !roster.keeps_owners_from(&now) => Some(crate::db::authority::REFUSED),
        _ => None,
    }
}

/// Closes the channel in `room` for everyone: its room, history, rules,
/// members and those kept out of it are deleted, and whoever has it open
/// is told ([`RoomEvent::Closed`]). For its owners and for the server's
/// moderators alike. False if `room` is not a channel's.
pub(crate) async fn close_channel(state: &AppState, room: &str) -> anyhow::Result<bool> {
    let _writing = state.room_locks.lock(room).await;
    let Some(gone) = state.db.close_channel(room).await? else {
        return Ok(false);
    };
    let mut rooms = state.rooms.lock();
    for room in &gone {
        rooms.closed(room);
    }
    Ok(true)
}

/// Whether `signature` is identity key `key`'s, for `action` in `room` on the
/// connection with `challenge`.
fn signed_by(key: &[u8], challenge: &[u8], room: &str, action: &str, signature: &[u8]) -> bool {
    let message = hermod_proto::keys::channel_admin_message(challenge, room, action);
    hermod_proto::keys::verify(key, &message, signature)
}

/// Whether `rules` may keep out someone `before` let in: a ban that was
/// not there, or another list of servers. A due for it that bans nobody
/// in the group is refused by the device asked, and given up.
fn bans_more(
    before: Option<&hermod_proto::moderation::Policy>,
    rules: &hermod_proto::moderation::Policy,
) -> bool {
    let Some(before) = before else {
        return !rules.banned.is_empty() || !rules.servers.is_empty() || rules.local_to.is_some();
    };
    rules.banned.iter().any(|b| !before.banned.contains(b))
        || rules.servers != before.servers
        || rules.local_to != before.local_to
}

/// Takes a channel's new state into use and tells the room.
fn channel_changed(state: &AppState, room: &str, channel: ChannelState) {
    let (admins, limit) = channel_rules(room, &Some(channel.clone()));
    let talk_limit = effective_limit(state, limit);
    let retention = state
        .config
        .history
        .min(history::channel_retention(room, Some(&channel)));
    let listeners = rule_listeners(room, &Some(channel.clone()));
    let most_quality = rule_quality(room, &Some(channel.clone()));
    let mut rooms = state.rooms.lock();
    rooms.set_channel(room, admins, limit);
    rooms.set_listeners(room, listeners);
    rooms.set_most_quality(room, most_quality);
    rooms.set_retention(room, retention, false);
    rooms.broadcast_all(
        room,
        &RoomEvent::ChannelChanged {
            room: room.to_string(),
            state: channel,
            talk_limit,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rules ban more than before with a new ban, another list of
    /// servers or a channel kept to one server; not when a ban is lifted.
    #[test]
    fn rules_that_ban_more_are_told_apart() {
        use hermod_proto::moderation::Policy;
        let rules = |banned: &[&str], servers: &[&str]| Policy {
            banned: banned.iter().map(|b| b.to_string()).collect(),
            servers: servers.iter().map(|s| s.to_string()).collect(),
            ..Policy::default()
        };
        assert!(!bans_more(None, &rules(&[], &[])));
        assert!(bans_more(None, &rules(&["sam@example.org"], &[])));
        let before = rules(&["sam@example.org"], &[]);
        assert!(!bans_more(Some(&before), &rules(&["sam@example.org"], &[])));
        assert!(!bans_more(Some(&before), &rules(&[], &[])));
        assert!(bans_more(
            Some(&before),
            &rules(&["sam@example.org", "@example.net"], &[])
        ));
        assert!(bans_more(
            Some(&before),
            &rules(&["sam@example.org"], &["example.org"])
        ));
    }

    #[tokio::test]
    async fn room_locks_are_per_room_and_dropped_when_unused() {
        let locks = RoomLocks::default();
        let a = locks.lock("a").await;
        // Another room is not held up.
        let b = tokio::time::timeout(Duration::from_secs(1), locks.lock("b")).await;
        assert!(b.is_ok());
        // The same room waits.
        let again = tokio::time::timeout(Duration::from_millis(50), locks.lock("a")).await;
        assert!(again.is_err());
        drop((a, b));
        for i in 0..200 {
            drop(locks.lock(&format!("room {i}")).await);
        }
        assert!(locks.len() <= 128, "{} kept", locks.len());
    }

    /// An open looks for what keeps an account out before it is in the
    /// room, and the staff look for who is in a room after they wrote
    /// down what they decided. What is decided between the two is
    /// found by the look an open takes once it is in the room.
    #[tokio::test]
    async fn an_open_looks_again_for_what_was_decided_while_it_opened() {
        let config = crate::Config {
            domain: "example.org".into(),
            ..crate::Config::default()
        };
        let db = crate::Db::open_in_memory().await.unwrap();
        let state = AppState::open(Arc::new(config), db, false).await.unwrap();
        let db = &state.db;
        let kim = db.create_user("Kim", "a password").await.unwrap().id;
        let look = |room: &'static str, is_channel, public| {
            let state = state.clone();
            async move {
                kept_out_since(&state, 1, kim, room, is_channel, public)
                    .await
                    .unwrap()
            }
        };
        let server = || "example.org".to_string();
        // Nothing was decided: the account stays, in a channel and in
        // a conversation.
        assert_eq!(look("lobby", true, true).await, None);
        assert_eq!(look("den", true, false).await, None);
        assert_eq!(look("chat", false, false).await, None);
        // Kept out of public channels: out of those, and no other.
        assert!(db.set_restricted("Kim", true).await.unwrap());
        assert_eq!(
            look("lobby", true, true).await,
            Some(RoomEvent::Restricted {
                room: "lobby".into(),
                server: server(),
            })
        );
        assert_eq!(look("den", true, false).await, None);
        assert!(db.set_restricted("Kim", false).await.unwrap());
        // A capacity row alone never proves continuity through a join lock.
        db.hold_for_review("den").await;
        db.note_member("den", kim).await.unwrap();
        assert!(matches!(
            look("den", true, false).await,
            Some(RoomEvent::Error { message, .. }) if message=="New joins are locked for this channel."
        ));
        assert_eq!(look("lobby", true, true).await, None);
        // Made local to the server: out of what other servers reach,
        // a conversation one follows and a channel open to them.
        db.set_local_account(kim, true, true).await.unwrap();
        assert_eq!(look("chat", false, false).await, None);
        db.follow_room("chat", "example.net", history::now())
            .await
            .unwrap();
        let local = |room: &str| {
            Some(RoomEvent::Unreachable {
                room: room.into(),
                hub: server(),
                problem: LookupProblem::LocalAccount,
            })
        };
        assert_eq!(look("chat", false, false).await, local("chat"));
        assert_eq!(look("lobby", true, true).await, local("lobby"));
    }
}
