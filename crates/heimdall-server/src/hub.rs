//! Live state of account connections: who is logged in on which devices,
//! talk to Echo, and devices waiting to be linked. Conversations on the
//! same connections are kept in [`crate::rooms`]. Every method runs under
//! one lock and never awaits.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use heimdall_proto::{AudioUp, ECHO_STREAM, FRAME_MS, MAX_TALK_SECONDS, ServerMessage, name_key};
use tokio::sync::mpsc;

pub type ConnId = u64;

/// Pause between letting go to Echo and hearing the playback.
pub const ECHO_DELAY: Duration = Duration::from_millis(400);

/// Most frames one echo recording keeps, a little over the default talk
/// limit. Anything longer is cut by the talk limit first.
const ECHO_MAX_FRAMES: usize = (MAX_TALK_SECONDS as usize + 5) * 1000 / FRAME_MS as usize;

/// How long a new device waits to be linked.
pub const LINK_WAIT: Duration = Duration::from_secs(10 * 60);

pub enum Outbound {
    Text(String),
    Binary(Vec<u8>),
    /// Close the connection after sending what is queued.
    Close,
}

/// What a queued message is counted as: its bytes, and a little for the
/// queue's own bookkeeping, so that many tiny messages count too.
const QUEUED_OVERHEAD: usize = 64;

impl Outbound {
    fn cost(&self) -> usize {
        match self {
            Outbound::Text(s) => s.len() + QUEUED_OVERHEAD,
            Outbound::Binary(b) => b.len() + QUEUED_OVERHEAD,
            Outbound::Close => 0,
        }
    }
}

/// What is waiting to go out to one connection, shared by both ends.
struct Queued {
    bytes: AtomicUsize,
    budget: usize,
    /// Set once the queue ran over its budget: the connection is closing.
    over: AtomicBool,
    wake: tokio::sync::Notify,
}

/// The sending end of a connection's outgoing queue. The queue is counted
/// in bytes, not messages: a client that stops reading must not make the
/// server hold on to everything sent its way (one vault is half a
/// megabyte). Past the budget the connection is closed, and the client
/// can come back and fetch what it missed.
#[derive(Clone)]
pub struct OutTx {
    tx: mpsc::UnboundedSender<Outbound>,
    queued: Arc<Queued>,
}

/// The writer's end of a connection's outgoing queue.
pub struct OutRx {
    rx: mpsc::UnboundedReceiver<Outbound>,
    queued: Arc<Queued>,
}

/// A connection's outgoing queue, holding at most `budget` bytes.
pub fn out_queue(budget: usize) -> (OutTx, OutRx) {
    let (tx, rx) = mpsc::unbounded_channel();
    let queued = Arc::new(Queued {
        bytes: AtomicUsize::new(0),
        budget,
        over: AtomicBool::new(false),
        wake: tokio::sync::Notify::new(),
    });
    (
        OutTx {
            tx,
            queued: queued.clone(),
        },
        OutRx { rx, queued },
    )
}

impl OutTx {
    /// Queues a message without waiting. Err if the connection is closing,
    /// or this message would take its queue over the budget, which closes
    /// it.
    #[allow(clippy::result_unit_err)]
    pub fn send(&self, msg: Outbound) -> Result<(), ()> {
        let q = &self.queued;
        if q.over.load(Ordering::SeqCst) {
            return Err(());
        }
        let cost = msg.cost();
        let before = q.bytes.fetch_add(cost, Ordering::SeqCst);
        if before + cost > q.budget {
            q.bytes.fetch_sub(cost, Ordering::SeqCst);
            q.over.store(true, Ordering::SeqCst);
            q.wake.notify_one();
            return Err(());
        }
        self.tx.send(msg).map_err(|_| {
            q.bytes.fetch_sub(cost, Ordering::SeqCst);
        })
    }
}

impl OutRx {
    /// The next message to write, or None once the connection should
    /// close: every sender is gone, or the queue ran over its budget.
    pub async fn recv(&mut self) -> Option<Outbound> {
        if self.over_budget() {
            return None;
        }
        tokio::select! {
            biased;
            _ = self.queued.wake.notified() => None,
            msg = self.rx.recv() => {
                if let Some(m) = &msg {
                    self.queued.bytes.fetch_sub(m.cost(), Ordering::SeqCst);
                }
                msg
            }
        }
    }

    /// Whether the queue ran over its budget.
    pub fn over_budget(&self) -> bool {
        self.queued.over.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct Echo {
    /// The turn being recorded: its stream and when it started.
    talk: Option<(u32, Instant)>,
    /// Frames of the current turn, as received.
    recording: Vec<(u32, Vec<u8>)>,
    /// Raised to stop a playback that is still running.
    playback_cancel: Option<Arc<AtomicBool>>,
}

impl Echo {
    fn cancel_playback(&mut self) {
        if let Some(cancel) = self.playback_cancel.take() {
            cancel.store(true, Ordering::SeqCst);
        }
    }
}

/// One account connection. An account may have several at once.
struct User {
    id: i64,
    name: String,
    /// Gets told about new sign-ups.
    admin: bool,
    /// The device token this connection logged in with, if any.
    device: Option<i64>,
    tx: OutTx,
    echo: Echo,
}

/// A new device waiting to be linked by one the account already has.
struct Waiting {
    conn: ConnId,
    message: Vec<u8>,
    since: Instant,
}

#[derive(Default)]
pub struct Hub {
    next_conn: ConnId,
    next_stream: u32,
    users: HashMap<ConnId, User>,
    /// Name key to the account's connections.
    names: HashMap<String, BTreeSet<ConnId>>,
    /// Per account id.
    waiting: HashMap<i64, Waiting>,
}

/// A playback the caller should start with [`crate::play_echo`].
pub struct EchoPlayback {
    pub tx: OutTx,
    pub stream: u32,
    pub frames: Vec<(u32, Vec<u8>)>,
    pub cancel: Arc<AtomicBool>,
}

impl Hub {
    pub fn is_online(&self, conn: ConnId) -> bool {
        self.users.contains_key(&conn)
    }

    /// All connections of an account, by name.
    pub fn conns_of(&self, name: &str) -> Vec<ConnId> {
        self.names
            .get(&name_key(name))
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Ends every session of an account but `keep`, telling it why.
    pub fn kick_others(&mut self, user_id: i64, keep: ConnId, message: &str) {
        for conn in self.conns_of_id(user_id) {
            if conn == keep {
                continue;
            }
            self.send(
                conn,
                &ServerMessage::Error {
                    message: message.to_string(),
                },
            );
            if let Some(user) = self.users.get(&conn) {
                let _ = user.tx.send(Outbound::Close);
            }
            self.disconnect(conn);
        }
    }

    /// All connections of an account, by id.
    pub fn conns_of_id(&self, user_id: i64) -> Vec<ConnId> {
        self.users
            .iter()
            .filter(|(_, u)| u.id == user_id)
            .map(|(c, _)| *c)
            .collect()
    }

    pub fn send(&self, conn: ConnId, msg: &ServerMessage) {
        if let Some(user) = self.users.get(&conn) {
            // A full queue means the client is not keeping up: it is
            // closed rather than stall everyone else.
            let _ = user.tx.send(Outbound::Text(msg.to_json()));
        }
    }

    /// Sends to every connection of an account but `except`.
    pub fn send_account(&self, user_id: i64, except: Option<ConnId>, msg: &ServerMessage) {
        for conn in self.conns_of_id(user_id) {
            if Some(conn) != except {
                self.send(conn, msg);
            }
        }
    }

    /// Adds a logged-in connection. Other connections of the same account
    /// stay: people use the app on more than one device.
    pub fn login(
        &mut self,
        tx: OutTx,
        id: i64,
        name: String,
        admin: bool,
        device: Option<i64>,
    ) -> ConnId {
        self.next_conn += 1;
        let conn = self.next_conn;
        self.names.entry(name_key(&name)).or_default().insert(conn);
        self.users.insert(
            conn,
            User {
                id,
                name,
                admin,
                device,
                tx,
                echo: Echo::default(),
            },
        );
        conn
    }

    /// Removes a connection. Safe to call twice.
    pub fn disconnect(&mut self, conn: ConnId) {
        let Some(mut user) = self.users.remove(&conn) else {
            return;
        };
        user.echo.cancel_playback();
        let key = name_key(&user.name);
        if let Some(set) = self.names.get_mut(&key) {
            set.remove(&conn);
            if set.is_empty() {
                self.names.remove(&key);
            }
        }
        if self.waiting.get(&user.id).is_some_and(|w| w.conn == conn) {
            self.waiting.remove(&user.id);
        }
    }

    /// Ends every session of an account, telling it why (an admin disabled
    /// it).
    pub fn kick(&mut self, name: &str, message: &str) {
        for conn in self.conns_of(name) {
            self.send(
                conn,
                &ServerMessage::Error {
                    message: message.to_string(),
                },
            );
            if let Some(user) = self.users.get(&conn) {
                let _ = user.tx.send(Outbound::Close);
            }
            self.disconnect(conn);
        }
    }

    /// Ends the sessions that logged in with a device token, which was
    /// just revoked.
    pub fn kick_device(&mut self, user_id: i64, device: i64, message: &str) {
        let conns: Vec<ConnId> = self
            .users
            .iter()
            .filter(|(_, u)| u.id == user_id && u.device == Some(device))
            .map(|(c, _)| *c)
            .collect();
        for conn in conns {
            self.send(
                conn,
                &ServerMessage::Notice {
                    message: message.to_string(),
                },
            );
            if let Some(user) = self.users.get(&conn) {
                let _ = user.tx.send(Outbound::Close);
            }
            self.disconnect(conn);
        }
    }

    /// Connections of admins who are online.
    pub fn admin_conns(&self) -> Vec<ConnId> {
        self.users
            .iter()
            .filter(|(_, u)| u.admin)
            .map(|(c, _)| *c)
            .collect()
    }

    // --- linking --------------------------------------------------------

    /// A new device of `conn`'s account waits to be linked. Its other
    /// devices hear so.
    pub fn link_start(&mut self, conn: ConnId, message: Vec<u8>) {
        let Some(user_id) = self.users.get(&conn).map(|u| u.id) else {
            return;
        };
        self.waiting.insert(
            user_id,
            Waiting {
                conn,
                message,
                since: Instant::now(),
            },
        );
        self.send_account(user_id, Some(conn), &ServerMessage::LinkWaiting);
    }

    /// Whether a device of the account waits to be linked.
    pub fn link_waiting(&self, user_id: i64) -> bool {
        self.waiting
            .get(&user_id)
            .is_some_and(|w| w.since.elapsed() < LINK_WAIT)
    }

    /// The waiting device's SPAKE2 message, for a device of the same account.
    pub fn link_fetch(&self, conn: ConnId) -> Option<Vec<u8>> {
        let user_id = self.users.get(&conn)?.id;
        let waiting = self
            .waiting
            .get(&user_id)
            .filter(|w| w.since.elapsed() < LINK_WAIT && w.conn != conn)?;
        Some(waiting.message.clone())
    }

    /// Passes the linking device's answer to the waiting one. False if none
    /// waits any more.
    pub fn link_answer(&mut self, conn: ConnId, message: Vec<u8>, sealed: Vec<u8>) -> bool {
        let Some(user_id) = self.users.get(&conn).map(|u| u.id) else {
            return false;
        };
        let Some(waiting) = self.waiting.remove(&user_id) else {
            return false;
        };
        if waiting.conn == conn || waiting.since.elapsed() >= LINK_WAIT {
            return false;
        }
        self.send(
            waiting.conn,
            &ServerMessage::LinkAnswered { message, sealed },
        );
        true
    }

    // --- echo -----------------------------------------------------------

    pub fn echo_start(&mut self, conn: ConnId) {
        let Some(user) = self.users.get_mut(&conn) else {
            return;
        };
        let stream = match user.echo.talk {
            // Repeat the grant so a confused client recovers.
            Some((stream, _)) => stream,
            None => {
                self.next_stream = self.next_stream.wrapping_add(1) | ECHO_STREAM;
                let echo = &mut user.echo;
                // Talking again cuts off the playback of the last turn.
                echo.cancel_playback();
                echo.recording.clear();
                echo.talk = Some((self.next_stream, Instant::now()));
                self.next_stream
            }
        };
        self.send(conn, &ServerMessage::EchoGranted { stream });
    }

    /// Ends a turn to Echo. With a `reason`, the server ended it, and says
    /// so. Returns the playback to start, if there is one.
    pub fn echo_end(&mut self, conn: ConnId, reason: Option<&str>) -> Option<EchoPlayback> {
        let user = self.users.get_mut(&conn)?;
        let (stream, _) = user.echo.talk.take()?;
        if let Some(reason) = reason {
            let msg = ServerMessage::EchoEnded {
                stream,
                reason: Some(reason.to_string()),
            };
            let _ = user.tx.send(Outbound::Text(msg.to_json()));
        }
        let frames = std::mem::take(&mut user.echo.recording);
        if frames.is_empty() {
            return None;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        user.echo.playback_cancel = Some(cancel.clone());
        let tx = user.tx.clone();
        self.next_stream = self.next_stream.wrapping_add(1) | ECHO_STREAM;
        Some(EchoPlayback {
            tx,
            stream: self.next_stream,
            frames,
            cancel,
        })
    }

    /// An audio frame, taken for Echo if a turn to Echo is on. False if
    /// it is not Echo's.
    pub fn audio(&mut self, conn: ConnId, bytes: &[u8]) -> bool {
        let Some(user) = self.users.get_mut(&conn) else {
            return false;
        };
        if user.echo.talk.is_none() {
            return false;
        }
        if let Ok(up) = AudioUp::decode(bytes)
            && user.echo.recording.len() < ECHO_MAX_FRAMES
        {
            user.echo.recording.push((up.seq, up.payload));
        }
        true
    }

    /// Ends every turn to Echo that has run past `max_talk`, and forgets
    /// devices that waited too long to be linked.
    pub fn expire(&mut self, max_talk: Duration) -> Vec<EchoPlayback> {
        self.waiting.retain(|_, w| w.since.elapsed() < LINK_WAIT);
        let expired: Vec<ConnId> = self
            .users
            .iter()
            .filter(|(_, u)| {
                u.echo
                    .talk
                    .is_some_and(|(_, started)| started.elapsed() >= max_talk)
            })
            .map(|(&c, _)| c)
            .collect();
        expired
            .into_iter()
            .filter_map(|conn| self.echo_end(conn, Some("time limit reached")))
            .collect()
    }
}
