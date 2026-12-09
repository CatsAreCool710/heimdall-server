//! Room connections: the only place conversations happen.
//!
//! There are two kinds. An anonymous one, admitted with a pass, never says
//! whose it is; contacts' rooms open only there. A signed-in one, admitted
//! with a ticket from the account connection, is for public channels: the
//! server knows whose it is, so it can keep out accounts a channel's rules
//! ban. Either opens a room by signing a challenge with the room's auth
//! key, which only those who know the room key can do.
//!
//! For each room the server keeps an MLS group it cannot open (sealed with
//! the room key), orders its commits, passes on sealed notes, and keeps one
//! talker at a time. It logs nothing about who is in which room.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use futures_util::StreamExt;
use futures_util::stream::SplitStream;
use heimdall_proto::{
    AudioDown, AudioUp, MAX_GROUP_MESSAGE, MAX_NOTE, PROTOCOL_VERSION, Pass, RoomCommit, RoomEvent,
    RoomRequest, room_id, valid_room, verify_room_proof,
};
use tokio::sync::mpsc;

use heimdall_proto::moderation::ChannelState;

use crate::AppState;
use crate::hub::Outbound;

pub type RoomConnId = u64;

/// Most rooms one connection may have open.
const MAX_OPEN_ROOMS: usize = 500;
/// How many admin key handovers a channel keeps.
const MAX_HANDOVERS: usize = 32;
/// The longest a channel's signed rules may be.
const MAX_POLICY: usize = 64 * 1024;

/// Notes, lookups and deliveries one connection may send per minute.
const MESSAGES_PER_MINUTE: u32 = 600;

/// Audio frames a connection may send per second: 20 ms frames make 50,
/// and a little more rides out bursts after a stall.
const FRAMES_PER_SECOND: u32 = 75;

/// Longest push watch name: they are random ids.
const MAX_WATCH: usize = 64;

/// Longest push endpoint URL.
const MAX_ENDPOINT: usize = 1024;

/// Most commits one Fetch passes on, and most bytes of them. Further
/// behind, the device joins afresh from the GroupInfo instead.
const MAX_FETCH_COMMITS: u64 = 64;
const MAX_FETCH_BYTES: usize = 1 << 20;

/// How long a room ticket is good for, and how many may be out at once.
const TICKET_LIFE: Duration = Duration::from_secs(60);
const MAX_TICKETS: usize = 10_000;

/// Tickets handed out on account connections, each opening one signed-in
/// room connection as that account.
#[derive(Default)]
pub struct Tickets(HashMap<Vec<u8>, (String, Instant)>);

impl Tickets {
    /// A new ticket for the account at `address`; `None` if too many are
    /// out.
    pub fn issue(&mut self, address: String) -> Option<Vec<u8>> {
        self.0.retain(|_, (_, at)| at.elapsed() < TICKET_LIFE);
        if self.0.len() >= MAX_TICKETS {
            return None;
        }
        let mut ticket = vec![0u8; 32];
        getrandom::fill(&mut ticket).expect("the system random number generator works");
        self.0.insert(ticket.clone(), (address, Instant::now()));
        Some(ticket)
    }

    /// Uses up a ticket: the account it is for, if it is good.
    pub fn take(&mut self, ticket: &[u8]) -> Option<String> {
        let (address, at) = self.0.remove(ticket)?;
        (at.elapsed() < TICKET_LIFE).then_some(address)
    }
}

/// After the server cuts a turn for running too long, the same connection
/// waits this long before it may take the floor again, so others get a go.
const FLOOR_COOLDOWN: Duration = Duration::from_secs(3);

struct RoomConn {
    tx: mpsc::Sender<Outbound>,
    /// For a signed-in connection: whose it is.
    account: Option<String>,
    /// Room id to this connection's number in it.
    rooms: HashMap<String, u32>,
    /// The auth keys rooms were opened with, for creating them.
    keys: HashMap<String, Vec<u8>>,
    /// The room this connection talks in, and its stream.
    talk: Option<(String, u32, Instant)>,
    /// When the server last cut this connection's turn for its length.
    cut_at: Option<Instant>,
}

#[derive(Default)]
struct LiveRoom {
    next_sub: u32,
    /// Connection number in the room to connection.
    subs: BTreeMap<u32, RoomConnId>,
    /// Push watches of devices listening right now.
    watching: HashMap<RoomConnId, String>,
    /// Who holds the floor: connection, stream, and their sealed note.
    talker: Option<(RoomConnId, u32, Vec<u8>)>,
    /// For a channel with admins: its admin key.
    admin_key: Option<Vec<u8>>,
    /// The longest turn its admins set, if shorter than the server's.
    talk_limit: Option<Duration>,
}

/// Live state of all room connections.
#[derive(Default)]
pub struct Rooms {
    next_conn: RoomConnId,
    next_stream: u32,
    conns: HashMap<RoomConnId, RoomConn>,
    rooms: HashMap<String, LiveRoom>,
}

fn send_to(tx: &mpsc::Sender<Outbound>, event: &RoomEvent) {
    let _ = tx.try_send(Outbound::Text(event.to_json()));
}

impl Rooms {
    pub fn connect(&mut self, tx: mpsc::Sender<Outbound>, account: Option<String>) -> RoomConnId {
        self.next_conn += 1;
        self.conns.insert(
            self.next_conn,
            RoomConn {
                tx,
                account,
                rooms: HashMap::new(),
                keys: HashMap::new(),
                talk: None,
                cut_at: None,
            },
        );
        self.next_conn
    }

    pub fn send(&self, conn: RoomConnId, event: &RoomEvent) {
        if let Some(c) = self.conns.get(&conn) {
            send_to(&c.tx, event);
        }
    }

    /// Sends to the room's connections, but not `except`.
    fn broadcast(&self, room: &str, except: Option<RoomConnId>, event: &RoomEvent) {
        let Some(live) = self.rooms.get(room) else {
            return;
        };
        let json = event.to_json();
        for conn in live.subs.values().filter(|c| Some(**c) != except) {
            if let Some(c) = self.conns.get(conn) {
                let _ = c.tx.try_send(Outbound::Text(json.clone()));
            }
        }
    }

    pub fn disconnect(&mut self, conn: RoomConnId) {
        self.talk_end(conn, None);
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        for room in c.rooms.into_keys() {
            self.drop_sub(conn, &room);
        }
    }

    fn drop_sub(&mut self, conn: RoomConnId, room: &str) {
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
        } else {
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

    /// Whose a signed-in connection is; `None` for an anonymous one.
    pub fn account(&self, conn: RoomConnId) -> Option<String> {
        self.conns.get(&conn)?.account.clone()
    }

    /// Puts the accounts the channel's rules do not allow out of its room.
    pub fn rule_out(&mut self, room: &str, channel: &ChannelState) {
        let Some(live) = self.rooms.get(room) else {
            return;
        };
        let rules = channel.rules();
        let out: Vec<RoomConnId> = live
            .subs
            .values()
            .copied()
            .filter(|c| {
                self.conns.get(c).is_some_and(|c| {
                    c.account
                        .as_ref()
                        .is_none_or(|a| rules.as_ref().is_some_and(|r| !r.allows(a)))
                })
            })
            .collect();
        for conn in out {
            self.leave(conn, room);
            self.send(
                conn,
                &RoomEvent::Banned {
                    room: room.to_string(),
                },
            );
        }
    }

    /// Whether the connection has the room open.
    pub fn is_open(&self, conn: RoomConnId, room: &str) -> bool {
        self.conns
            .get(&conn)
            .is_some_and(|c| c.rooms.contains_key(room))
    }

    /// Opens a room for a connection that proved it may. Returns its number
    /// in the room and the others', or `None` if it has too many open.
    pub fn open(
        &mut self,
        conn: RoomConnId,
        room: &str,
        auth_key: Vec<u8>,
        watch: Option<String>,
    ) -> Option<(u32, Vec<u32>)> {
        let c = self.conns.get(&conn)?;
        if !c.rooms.contains_key(room) && c.rooms.len() >= MAX_OPEN_ROOMS {
            return None;
        }
        self.conns
            .get_mut(&conn)?
            .keys
            .insert(room.to_string(), auth_key);
        let c = self.conns.get(&conn)?;
        if let Some(sub) = c.rooms.get(room) {
            let others = self.rooms[room]
                .subs
                .keys()
                .copied()
                .filter(|s| s != sub)
                .collect();
            return Some((*sub, others));
        }
        let live = self.rooms.entry(room.to_string()).or_default();
        live.next_sub += 1;
        let sub = live.next_sub;
        let others: Vec<u32> = live.subs.keys().copied().collect();
        live.subs.insert(sub, conn);
        if let Some(watch) = watch {
            live.watching.insert(conn, watch);
        }
        self.conns
            .get_mut(&conn)?
            .rooms
            .insert(room.to_string(), sub);
        self.broadcast(
            room,
            Some(conn),
            &RoomEvent::Joined {
                room: room.to_string(),
                sub,
            },
        );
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
        if let Some(c) = self.conns.get_mut(&conn) {
            c.rooms.remove(room);
            c.keys.remove(room);
        }
        self.drop_sub(conn, room);
    }

    /// The room is gone: everyone in it is told, and it is closed for them.
    pub fn closed(&mut self, room: &str) {
        let Some(live) = self.rooms.get(room) else {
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

    /// Passes an accepted commit to the room's other connections.
    pub fn committed(&self, conn: RoomConnId, room: &str, epoch: u64, commit: Vec<u8>) {
        self.broadcast(
            room,
            Some(conn),
            &RoomEvent::Committed {
                room: room.to_string(),
                epoch,
                commit,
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

    /// Starts a talk turn if the room's floor is free. Returns the push
    /// watches of devices that are not listening, to wake.
    /// A channel's admin key and longest turn, as the database has them.
    pub fn set_channel(&mut self, room: &str, admin_key: Option<Vec<u8>>, limit: Option<Duration>) {
        if let Some(live) = self.rooms.get_mut(room) {
            live.admin_key = admin_key;
            live.talk_limit = limit;
        }
    }

    /// The admin key of a channel's room.
    pub fn admin_key(&self, room: &str) -> Option<Vec<u8>> {
        self.rooms.get(room)?.admin_key.clone()
    }

    pub fn broadcast_all(&self, room: &str, event: &RoomEvent) {
        self.broadcast(room, None, event);
    }

    /// Puts connection number `sub` out of `room`. False if there is none.
    pub fn kick(&mut self, room: &str, sub: u32) -> bool {
        let Some(conn) = self.rooms.get(room).and_then(|l| l.subs.get(&sub)).copied() else {
            return false;
        };
        self.leave(conn, room);
        self.send(
            conn,
            &RoomEvent::Kicked {
                room: room.to_string(),
            },
        );
        true
    }

    /// `takeover`: a channel admin asks, and takes the floor from whoever
    /// has it.
    pub fn talk_start(
        &mut self,
        conn: RoomConnId,
        room: &str,
        note: Vec<u8>,
        takeover: bool,
    ) -> Option<HashSet<String>> {
        let c = self.conns.get(&conn)?;
        let Some(from) = c.rooms.get(room).copied() else {
            self.send(
                conn,
                &RoomEvent::Error {
                    message: "open the room first".into(),
                },
            );
            return None;
        };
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
                        message: "you are already talking somewhere else".into(),
                    },
                );
            }
            return None;
        }
        if c.cut_at.is_some_and(|at| at.elapsed() < FLOOR_COOLDOWN) {
            self.send(
                conn,
                &RoomEvent::Error {
                    message: "your last turn ran out of time; wait a moment".into(),
                },
            );
            return None;
        }
        if takeover
            && let Some(holder) = self
                .rooms
                .get(room)
                .and_then(|l| l.talker.as_ref())
                .map(|t| t.0)
        {
            self.talk_end(holder, Some("a channel admin took over"));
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
        self.next_stream = self.next_stream.wrapping_add(1);
        let stream = self.next_stream;
        live.talker = Some((conn, stream, note.clone()));
        let listening: HashSet<String> = live.watching.values().cloned().collect();
        self.conns.get_mut(&conn)?.talk = Some((room.to_string(), stream, Instant::now()));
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
        let Some((room, stream, _)) = self.conns.get_mut(&conn).and_then(|c| c.talk.take()) else {
            return;
        };
        if let Some(live) = self.rooms.get_mut(&room)
            && live.talker.as_ref().is_some_and(|(c, _, _)| *c == conn)
        {
            live.talker = None;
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

    pub fn audio(&self, conn: RoomConnId, bytes: &[u8]) {
        let Ok(up) = AudioUp::decode(bytes) else {
            return;
        };
        // Frames outside a talk turn are stragglers; dropped.
        let Some((room, stream, _)) = self.conns.get(&conn).and_then(|c| c.talk.as_ref()) else {
            return;
        };
        let Some(live) = self.rooms.get(room) else {
            return;
        };
        let frame = AudioDown {
            stream: *stream,
            seq: up.seq,
            payload: up.payload,
        }
        .encode();
        for target in live.subs.values().filter(|c| **c != conn) {
            if let Some(c) = self.conns.get(target) {
                let _ = c.tx.try_send(Outbound::Binary(frame.clone()));
            }
        }
    }

    pub fn expire_talks(&mut self, max_talk: Duration) {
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
            self.talk_end(conn, Some("time limit reached"));
            if let Some(c) = self.conns.get_mut(&conn) {
                c.cut_at = Some(Instant::now());
            }
        }
    }

    /// How many rooms have someone in them, for the admin overview.
    pub fn live_count(&self) -> usize {
        self.rooms.len()
    }
}

/// Checks a pass and uses it up.
async fn admit(state: &AppState, pass: &Pass) -> Result<(), String> {
    if !state.passes.check(pass) {
        return Err("that pass is not valid; get new ones".into());
    }
    match state.db.spend_pass(pass.day, &pass.input).await {
        Ok(true) => Ok(()),
        Ok(false) => Err("that pass was used already".into()),
        Err(e) => {
            tracing::error!("spending a pass: {e:#}");
            Err("server error".into())
        }
    }
}

/// Runs a room connection whose first message was `Hello`: sends the
/// pass keys, takes a pass, then serves requests.
pub(crate) async fn run(
    state: AppState,
    mut stream: SplitStream<WebSocket>,
    tx: mpsc::Sender<Outbound>,
    hello: RoomRequest,
) {
    let reply = |event: RoomEvent| {
        let _ = tx.try_send(Outbound::Text(event.to_json()));
    };
    let RoomRequest::Hello { protocol } = hello else {
        return;
    };
    if protocol != PROTOCOL_VERSION {
        return reply(RoomEvent::Error {
            message: format!(
                "this server speaks protocol version {PROTOCOL_VERSION}, the client speaks {protocol}; update the client"
            ),
        });
    }
    reply(RoomEvent::Keys {
        pass_keys: state.passes.keys(),
    });
    let first = match tokio::time::timeout(crate::LOGIN_TIMEOUT, stream.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => RoomRequest::from_json(text.as_str()).ok(),
        _ => return,
    };
    let account = match first {
        Some(RoomRequest::Pass { pass }) => {
            if let Err(message) = admit(&state, &pass).await {
                tokio::time::sleep(crate::LOGIN_FAILURE_DELAY).await;
                return reply(RoomEvent::Error { message });
            }
            None
        }
        Some(RoomRequest::Ticket { ticket }) => {
            let account = state.tickets.lock().unwrap().take(&ticket);
            if account.is_none() {
                tokio::time::sleep(crate::LOGIN_FAILURE_DELAY).await;
                return reply(RoomEvent::Error {
                    message: "that ticket is not valid; get a new one".into(),
                });
            }
            account
        }
        _ => {
            return reply(RoomEvent::Error {
                message: "show a pass first".into(),
            });
        }
    };
    let challenge = heimdall_proto::passes::random_challenge();
    tracing::debug!(signed_in = account.is_some(), "room connection admitted");
    let conn = state.rooms.lock().unwrap().connect(tx.clone(), account);
    reply(RoomEvent::Ready {
        challenge: challenge.to_vec(),
    });

    let mut budget = (MESSAGES_PER_MINUTE, Instant::now());
    let mut frames = (FRAMES_PER_SECOND, Instant::now());
    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            Message::Text(text) => {
                if budget.1.elapsed() >= Duration::from_secs(60) {
                    budget = (MESSAGES_PER_MINUTE, Instant::now());
                }
                if budget.0 == 0 {
                    state.rooms.lock().unwrap().send(
                        conn,
                        &RoomEvent::Error {
                            message: "slow down".into(),
                        },
                    );
                    continue;
                }
                budget.0 -= 1;
                match RoomRequest::from_json(text.as_str()) {
                    Ok(request) => handle(&state, conn, &challenge, request).await,
                    Err(e) => state.rooms.lock().unwrap().send(
                        conn,
                        &RoomEvent::Error {
                            message: e.to_string(),
                        },
                    ),
                }
            }
            Message::Binary(bytes) => {
                if frames.1.elapsed() >= Duration::from_secs(1) {
                    frames = (FRAMES_PER_SECOND, Instant::now());
                }
                // Faster than anyone talks: dropped.
                if frames.0 > 0 {
                    frames.0 -= 1;
                    state.rooms.lock().unwrap().audio(conn, &bytes);
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    state.rooms.lock().unwrap().disconnect(conn);
}

fn reject(state: &AppState, conn: RoomConnId, room: String, reason: &str) {
    state.rooms.lock().unwrap().send(
        conn,
        &RoomEvent::Rejected {
            room,
            reason: reason.to_string(),
        },
    );
}

/// Handles one request; failures in the database are logged and reported
/// as a server error.
async fn handle(state: &AppState, conn: RoomConnId, challenge: &[u8], request: RoomRequest) {
    if let Err(e) = handle_inner(state, conn, challenge, request).await {
        tracing::error!("room request: {e:#}");
        state.rooms.lock().unwrap().send(
            conn,
            &RoomEvent::Error {
                message: "server error".into(),
            },
        );
    }
}

// `return Ok(send(..))` reads best here: reply, then stop.
#[allow(clippy::unit_arg)]
async fn handle_inner(
    state: &AppState,
    conn: RoomConnId,
    challenge: &[u8],
    request: RoomRequest,
) -> anyhow::Result<()> {
    let db = &state.db;
    let send = |event: RoomEvent| state.rooms.lock().unwrap().send(conn, &event);
    let open = |room: &str| state.rooms.lock().unwrap().is_open(conn, room);
    match request {
        RoomRequest::Hello { .. } | RoomRequest::Pass { .. } | RoomRequest::Ticket { .. } => {
            send(RoomEvent::Error {
                message: "already admitted".into(),
            })
        }
        RoomRequest::Directory { name } => {
            let name = match state.config.local_name(&name) {
                Ok(name) => name,
                Err(message) => return Ok(send(RoomEvent::Error { message })),
            };
            let event = match db.directory(&name).await? {
                Some((name, identity, devices)) => RoomEvent::DirectoryEntry {
                    name,
                    identity: Some(identity),
                    devices,
                },
                None => RoomEvent::DirectoryEntry {
                    name: name.trim().to_string(),
                    identity: None,
                    devices: Vec::new(),
                },
            };
            send(event);
        }
        RoomRequest::ChannelFind { name } => {
            let query = name.clone();
            let found = match state.config.local_name(&name) {
                Ok(name) => db.find_channel(&name).await?,
                Err(_) => None,
            };
            send(RoomEvent::Channel {
                query,
                name: found,
                created: false,
            });
        }
        RoomRequest::ChannelCreate { name, admin_key } => {
            if admin_key.as_ref().is_some_and(|k| k.len() != 32) {
                return Ok(send(RoomEvent::Error {
                    message: "that admin key is not a key".into(),
                }));
            }
            let query = name.clone();
            let name = match state.config.local_name(&name) {
                Ok(name) => name,
                Err(message) => return Ok(send(RoomEvent::Error { message })),
            };
            match db.create_channel(&name, admin_key.as_deref()).await? {
                Ok(Some(stored)) => send(RoomEvent::Channel {
                    query,
                    name: Some(stored),
                    created: true,
                }),
                Ok(None) => send(RoomEvent::Channel {
                    query,
                    name: None,
                    created: false,
                }),
                Err(message) => send(RoomEvent::Error { message }),
            }
        }
        RoomRequest::Deliver { to, data } => {
            if data.len() > MAX_NOTE {
                {
                    send(RoomEvent::Error {
                        message: "that note is too large".into(),
                    });
                    return Ok(());
                }
            }
            let name = match state.config.local_name(&to) {
                Ok(name) => name,
                Err(message) => return Ok(send(RoomEvent::Error { message })),
            };
            match db.deliver(&name, &data).await? {
                Some((user_id, item)) => {
                    send(RoomEvent::Delivered { to });
                    let online = !state.hub.lock().unwrap().conns_of_id(user_id).is_empty();
                    let msg = heimdall_proto::ServerMessage::Inbox { items: vec![item] };
                    state.hub.lock().unwrap().send_account(user_id, None, &msg);
                    if !online {
                        tokio::spawn(crate::push::inbox(state.clone(), user_id));
                    }
                }
                None => send(RoomEvent::Error {
                    message: format!("could not leave a note for {}", to.trim()),
                }),
            }
        }
        RoomRequest::Open {
            room,
            auth_key,
            proof,
            watch,
        } => {
            if !valid_room(&room) {
                {
                    send(RoomEvent::Error {
                        message: "not a room id".into(),
                    });
                    return Ok(());
                }
            }
            if watch.as_ref().is_some_and(|w| w.len() > MAX_WATCH) {
                send(RoomEvent::Error {
                    message: "that push watch is too long".into(),
                });
                return Ok(());
            }
            // The id is a hash of the auth key, so a key that fits the id
            // is the room's own, whether or not the room exists yet.
            let stored = db.room(&room).await?;
            if room_id(&auth_key) != room || !verify_room_proof(&auth_key, challenge, &room, &proof)
            {
                {
                    send(RoomEvent::Error {
                        message: "that proof does not open the room".into(),
                    });
                    return Ok(());
                }
            }
            // Held until the room is open, so new rules cannot slip in
            // between checking them and opening.
            let _writing = state.channel_writes.lock().await;
            let found = db.channel_by_room(&room, &state.config.domain).await?;
            if let Some((_, channel)) = &found {
                let account = state.rooms.lock().unwrap().account(conn);
                let Some(account) = account else {
                    send(RoomEvent::Error {
                        message:
                            "channels open only on a signed-in room connection; update the client"
                                .into(),
                    });
                    return Ok(());
                };
                if channel.as_ref().is_some_and(|c| !c.allows(&account)) {
                    send(RoomEvent::Banned { room });
                    return Ok(());
                }
            }
            let channel = found.and_then(|(_, s)| s);
            let (admin_key, limit) = channel_rules(&channel);
            let talk_limit = effective_limit(state, limit);
            let opened = {
                let mut rooms = state.rooms.lock().unwrap();
                let opened = rooms.open(conn, &room, auth_key, watch);
                if opened.is_some() {
                    rooms.set_channel(&room, admin_key, limit);
                }
                opened
            };
            match opened {
                Some((sub, others)) => send(RoomEvent::Opened {
                    room,
                    sub,
                    exists: stored.is_some(),
                    others,
                    talk_limit,
                    channel,
                }),
                None => send(RoomEvent::Error {
                    message: "too many rooms open".into(),
                }),
            }
        }
        RoomRequest::Leave { room } => state.rooms.lock().unwrap().leave(conn, &room),
        RoomRequest::Close { room } => {
            if !open(&room) {
                {
                    send(RoomEvent::Error {
                        message: "open the room first".into(),
                    });
                    return Ok(());
                }
            }
            // Channels' rooms are made so nobody can close them.
            if !db.delete_room(&room).await? {
                {
                    send(RoomEvent::Error {
                        message: "that room cannot be closed".into(),
                    });
                    return Ok(());
                }
            }
            state.rooms.lock().unwrap().closed(&room);
        }
        RoomRequest::Fetch { room, from_epoch } => {
            if !open(&room) {
                {
                    reject(state, conn, room, "open the room first");
                    return Ok(());
                }
            }
            let Some((_, epoch, info)) = db.room(&room).await? else {
                {
                    send(RoomEvent::State {
                        room,
                        epoch: None,
                        commits: vec![],
                        group_info: None,
                    });
                    return Ok(());
                }
            };
            let mut commits = Vec::new();
            let mut caught_up = false;
            if let Some(from) =
                from_epoch.filter(|f| *f <= epoch && epoch - *f <= MAX_FETCH_COMMITS)
            {
                let found = db.room_commits(&room, from).await?;
                let bytes: usize = found.iter().map(|(_, c)| c.len()).sum();
                // With any gone, or too many to send, the device joins
                // afresh instead.
                if found.len() as u64 == epoch - from && bytes <= MAX_FETCH_BYTES {
                    commits = found;
                    caught_up = true;
                }
            }
            let commits = commits
                .into_iter()
                .map(|(epoch, commit)| RoomCommit { epoch, commit })
                .collect();
            send(RoomEvent::State {
                room,
                epoch: Some(epoch),
                commits,
                group_info: (!caught_up).then_some(info),
            });
        }
        RoomRequest::Create {
            room,
            group_info,
            closable,
        } => {
            if !open(&room) {
                {
                    reject(state, conn, room, "open the room first");
                    return Ok(());
                }
            }
            if group_info.len() > MAX_GROUP_MESSAGE {
                {
                    reject(state, conn, room, "the GroupInfo is too large");
                    return Ok(());
                }
            }
            // A channel's room must not be deletable: whoever made it
            // could otherwise wipe it for everyone.
            if closable && is_channel_room(state, db, &room).await? {
                reject(state, conn, room, "a channel's room cannot be closable");
                return Ok(());
            }
            // The auth key it was opened with was checked against the proof.
            let Some(auth_key) = state.rooms.lock().unwrap().pending_key(conn, &room) else {
                {
                    reject(state, conn, room, "open the room again");
                    return Ok(());
                }
            };
            if db
                .create_room(&room, &auth_key, &group_info, closable)
                .await?
            {
                send(RoomEvent::Accepted { room, epoch: 0 });
            } else {
                reject(state, conn, room, "someone else started it first");
            }
        }
        RoomRequest::Commit {
            room,
            epoch,
            commit,
            group_info,
        } => {
            if !open(&room) {
                {
                    reject(state, conn, room, "open the room first");
                    return Ok(());
                }
            }
            if commit.len() > MAX_GROUP_MESSAGE || group_info.len() > MAX_GROUP_MESSAGE {
                {
                    reject(state, conn, room, "the commit is too large");
                    return Ok(());
                }
            }
            match db.commit_room(&room, epoch, &commit, &group_info).await? {
                Some(new_epoch) => {
                    let rooms = state.rooms.lock().unwrap();
                    // The sender hears first, so its next commit cannot overtake.
                    rooms.send(
                        conn,
                        &RoomEvent::Accepted {
                            room: room.clone(),
                            epoch: new_epoch,
                        },
                    );
                    rooms.committed(conn, &room, epoch, commit);
                }
                None => reject(state, conn, room, "the group has moved on"),
            }
        }
        RoomRequest::Post { room, to, data } => {
            if data.len() > MAX_NOTE {
                {
                    send(RoomEvent::Error {
                        message: "that note is too large".into(),
                    });
                    return Ok(());
                }
            }
            state.rooms.lock().unwrap().post(conn, &room, to, data);
        }
        RoomRequest::TalkStart { room, note, admin } => {
            let takeover = admin.is_some_and(|sig| is_admin(state, challenge, &room, "talk", &sig));
            if note.len() > MAX_NOTE {
                {
                    send(RoomEvent::Error {
                        message: "that note is too large".into(),
                    });
                    return Ok(());
                }
            }
            let listening = state
                .rooms
                .lock()
                .unwrap()
                .talk_start(conn, &room, note, takeover);
            if let Some(listening) = listening {
                tokio::spawn(crate::push::talk(state.clone(), room, listening));
            }
        }
        RoomRequest::TalkEnd => state.rooms.lock().unwrap().talk_end(conn, None),
        RoomRequest::Kick {
            room,
            sub,
            signature,
        } => {
            if !open(&room) {
                send(RoomEvent::Error {
                    message: "open the room first".into(),
                });
                return Ok(());
            }
            if !is_admin(state, challenge, &room, &format!("kick {sub}"), &signature) {
                send(RoomEvent::Error {
                    message: "only a channel admin can do that".into(),
                });
                return Ok(());
            }
            state.rooms.lock().unwrap().kick(&room, sub);
        }
        RoomRequest::SetPolicy { room, policy } => {
            if !open(&room) {
                send(RoomEvent::Error {
                    message: "open the room first".into(),
                });
                return Ok(());
            }
            if policy.policy.len() > MAX_POLICY {
                send(RoomEvent::Error {
                    message: "those rules are too long".into(),
                });
                return Ok(());
            }
            let _writing = state.channel_writes.lock().await;
            let Some((name, Some(mut current))) =
                db.channel_by_room(&room, &state.config.domain).await?
            else {
                send(RoomEvent::Error {
                    message: "this channel has no admins".into(),
                });
                return Ok(());
            };
            let Some(key) = current.admin_key.clone() else {
                send(RoomEvent::Error {
                    message: "this channel has no admins".into(),
                });
                return Ok(());
            };
            let Some(rules) = policy.open(&key) else {
                send(RoomEvent::Error {
                    message: "those rules are not signed by the channel's admin key".into(),
                });
                return Ok(());
            };
            let version = current
                .policy
                .as_ref()
                .and_then(|p| {
                    serde_json::from_slice::<heimdall_proto::moderation::Policy>(&p.policy).ok()
                })
                .map_or(0, |p| p.version);
            if rules.room != room {
                send(RoomEvent::Error {
                    message: "those rules are for another channel".into(),
                });
                return Ok(());
            }
            if rules.version <= version {
                // Another admin got there first: send what the channel has
                // now, for the change to be made again on top of it.
                let (_, limit) = channel_rules(&Some(current.clone()));
                send(RoomEvent::RulesOutdated {
                    room: room.clone(),
                    state: current,
                    talk_limit: effective_limit(state, limit),
                });
                return Ok(());
            }
            current.policy = Some(policy);
            db.set_channel_state(&name, &current).await?;
            let ruled = current.clone();
            channel_changed(state, &room, current);
            state.rooms.lock().unwrap().rule_out(&room, &ruled);
        }
        RoomRequest::SetAdminKey {
            room,
            key,
            signature,
        } => {
            if !open(&room) {
                send(RoomEvent::Error {
                    message: "open the room first".into(),
                });
                return Ok(());
            }
            let _writing = state.channel_writes.lock().await;
            let found = db.channel_by_room(&room, &state.config.domain).await?;
            let Some((name, Some(mut current))) = found else {
                send(RoomEvent::Error {
                    message: "this channel has no admins".into(),
                });
                return Ok(());
            };
            let message = heimdall_proto::moderation::handover_message(&room, &key);
            let Some(old) = current.admin_key.clone().filter(|old| {
                key.len() == 32 && heimdall_proto::keys::verify(old, &message, &signature)
            }) else {
                send(RoomEvent::Error {
                    message: "only a channel admin can do that".into(),
                });
                return Ok(());
            };
            current
                .handovers
                .push(heimdall_proto::moderation::Handover {
                    from: old,
                    to: key.clone(),
                    signature,
                });
            let excess = current.handovers.len().saturating_sub(MAX_HANDOVERS);
            current.handovers.drain(..excess);
            current.admin_key = Some(key);
            db.set_channel_state(&name, &current).await?;
            channel_changed(state, &room, current);
        }
        RoomRequest::Watch {
            room,
            watch,
            endpoint,
            p256dh,
            auth,
        } => {
            if !open(&room) {
                {
                    send(RoomEvent::Error {
                        message: "open the room first".into(),
                    });
                    return Ok(());
                }
            }
            let Some(push) = &state.push else {
                {
                    send(RoomEvent::Error {
                        message: "this server does not send push notifications".into(),
                    });
                    return Ok(());
                }
            };
            if watch.len() > MAX_WATCH || endpoint.len() > MAX_ENDPOINT {
                send(RoomEvent::Error {
                    message: "that push watch is too long".into(),
                });
                return Ok(());
            }
            match push.check(&endpoint, &p256dh, &auth) {
                Ok((p256dh, auth)) => db.watch(&room, &watch, &endpoint, &p256dh, &auth).await?,
                Err(message) => send(RoomEvent::Error { message }),
            }
        }
        RoomRequest::Unwatch { room, watch } => {
            if open(&room) {
                db.unwatch(&room, &watch).await?;
            }
        }
    }
    Ok(())
}

/// Whether `room` is the room of a channel in the directory.
async fn is_channel_room(state: &AppState, db: &crate::Db, room: &str) -> anyhow::Result<bool> {
    let domain = &state.config.domain;
    Ok(db
        .list_channels()
        .await?
        .iter()
        .any(|name| heimdall_proto::channel_room_id(name, domain) == room))
}

/// The admin key and the admins' longest turn in a channel's state.
fn channel_rules(channel: &Option<ChannelState>) -> (Option<Vec<u8>>, Option<Duration>) {
    let Some(c) = channel else {
        return (None, None);
    };
    let limit = c
        .admin_key
        .as_ref()
        .zip(c.policy.as_ref())
        .and_then(|(key, p)| p.open(key))
        .filter(|p| p.talk_limit > 0)
        .map(|p| Duration::from_secs(p.talk_limit.into()));
    (c.admin_key.clone(), limit)
}

/// The longest turn in seconds, given the admins' limit.
fn effective_limit(state: &AppState, limit: Option<Duration>) -> u32 {
    let max = state.config.max_talk;
    limit.map_or(max, |l| l.min(max)).as_secs() as u32
}

/// Whether `signature` is the channel admin's, for `action` on this
/// connection.
fn is_admin(
    state: &AppState,
    challenge: &[u8],
    room: &str,
    action: &str,
    signature: &[u8],
) -> bool {
    let Some(key) = state.rooms.lock().unwrap().admin_key(room) else {
        return false;
    };
    let message = heimdall_proto::keys::channel_admin_message(challenge, room, action);
    heimdall_proto::keys::verify(&key, &message, signature)
}

/// Takes a channel's new state into use and tells the room.
fn channel_changed(state: &AppState, room: &str, channel: ChannelState) {
    let (admin_key, limit) = channel_rules(&Some(channel.clone()));
    let talk_limit = effective_limit(state, limit);
    let mut rooms = state.rooms.lock().unwrap();
    rooms.set_channel(room, admin_key, limit);
    rooms.broadcast_all(
        room,
        &RoomEvent::ChannelChanged {
            room: room.to_string(),
            state: channel,
            talk_limit,
        },
    );
}
