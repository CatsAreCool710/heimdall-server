//! Live state of account connections: who is logged in on which devices,
//! talk to Echo, and devices waiting to be linked. Conversations on the
//! same connections are kept in [`crate::rooms`]. Every method runs under
//! one lock and never awaits.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use hermod_proto::{AudioUp, ECHO_STREAM, FRAME_MS, ServerMessage, ServerRole, user_key};

/// The longest turn to Echo, whatever the server's longest turn: enough
/// to test a microphone, without keeping minutes of audio in memory.
pub const ECHO_SECONDS: u64 = 60;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub type ConnId = u64;

/// Pause between letting go to Echo and hearing the playback.
pub const ECHO_DELAY: Duration = Duration::from_millis(400);

/// Most frames one echo recording keeps, a little over the longest turn
/// allowed at the shortest frames. Anything longer is cut by the talk
/// limit first.
const ECHO_MAX_FRAMES: usize = (ECHO_SECONDS as usize + 5) * 1000 / FRAME_MS as usize;

/// Most bytes of audio one echo recording keeps: the same time at 104
/// kbit/s, more than the apps send at their highest quality: Opus at 48
/// kbit/s in 10 ms frames, each sealed with up to 45 bytes more, is
/// 84 kbit/s.
const ECHO_MAX_BYTES: usize = (ECHO_SECONDS as usize + 5) * 13_000;

/// How long a new device waits to be linked.
pub const LINK_WAIT: Duration = Duration::from_secs(10 * 60);

pub enum Outbound {
    Text(String),
    /// Shared, not copied, between everyone it goes to: one talker's
    /// audio goes to the whole channel 50 times a second.
    Binary(bytes::Bytes),
    /// Close the connection after sending what is queued.
    Close,
    /// As `Close`, from a server that is stopping: the close says it is
    /// going away (WebSocket code 1001), so apps come back by themselves.
    GoingAway,
}

/// What a queued message is counted as: its bytes, and a little for the
/// queue's own bookkeeping, so that many tiny messages count too.
const QUEUED_OVERHEAD: usize = 64;

impl Outbound {
    fn cost(&self) -> usize {
        match self {
            Outbound::Text(s) => s.len() + QUEUED_OVERHEAD,
            Outbound::Binary(b) => b.len() + QUEUED_OVERHEAD,
            Outbound::Close | Outbound::GoingAway => 0,
        }
    }
}

/// The bytes waiting to go out to every connection together. Each
/// connection has its own budget too, but thousands of connections each
/// just under theirs would still exhaust memory: past this one, the
/// connection with the most waiting is closed (its client comes back and
/// fetches what it missed).
pub struct SendBudget {
    limit: usize,
    total: AtomicUsize,
    next_id: AtomicU64,
    /// Every open queue, to find the largest when the budget runs out.
    queues: Mutex<HashMap<u64, Weak<Queued>>>,
}

impl SendBudget {
    pub fn new(limit: usize) -> Arc<SendBudget> {
        Arc::new(SendBudget {
            limit,
            total: AtomicUsize::new(0),
            next_id: AtomicU64::new(0),
            queues: Mutex::new(HashMap::new()),
        })
    }

    /// Bytes waiting to go out, on every connection together.
    pub fn queued(&self) -> usize {
        self.total.load(Ordering::SeqCst)
    }

    /// Closes the connections with the most waiting until `cost` more
    /// fits, or until `me` is the one closed. Call without holding any
    /// queue's lock.
    fn shed(&self, me: &Queued, cost: usize) {
        let queues = self.queues.lock();
        while self.queued() + cost > self.limit {
            let largest = queues
                .values()
                .filter_map(Weak::upgrade)
                .filter(|q| !q.closed.is_cancelled())
                .max_by_key(|q| q.state.lock().bytes);
            let Some(largest) = largest else { break };
            tracing::info!(
                queued = self.queued(),
                "the server's send budget is full; closing the connection with the most waiting"
            );
            largest.release(&mut largest.state.lock());
            if largest.id == me.id {
                break;
            }
        }
    }
}

/// What is waiting to go out to one connection, shared by both ends.
struct Queued {
    id: u64,
    budget: usize,
    /// Bytes waiting, under a lock so that releasing them all when the
    /// connection is closed cannot race a message being taken off.
    state: Mutex<QueueState>,
    /// Cancelled once the queue ran over its budget, or the server's: the
    /// connection is closing, and its writer stops at once.
    closed: CancellationToken,
    global: Arc<SendBudget>,
}

struct QueueState {
    bytes: usize,
}

impl Queued {
    /// Gives this queue's bytes back to the server's budget and closes it.
    fn release(&self, state: &mut QueueState) {
        if !self.closed.is_cancelled() {
            self.global.total.fetch_sub(state.bytes, Ordering::SeqCst);
            state.bytes = 0;
            self.closed.cancel();
        }
    }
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

/// A connection's outgoing queue, holding at most `budget` bytes, and
/// counted in the server's `global` budget too.
pub fn out_queue(budget: usize, global: &Arc<SendBudget>) -> (OutTx, OutRx) {
    let (tx, rx) = mpsc::unbounded_channel();
    let queued = Arc::new(Queued {
        id: global.next_id.fetch_add(1, Ordering::SeqCst),
        budget,
        state: Mutex::new(QueueState { bytes: 0 }),
        closed: CancellationToken::new(),
        global: global.clone(),
    });
    global
        .queues
        .lock()
        .insert(queued.id, Arc::downgrade(&queued));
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
        let cost = msg.cost();
        if q.global.queued() + cost > q.global.limit {
            q.global.shed(q, cost);
        }
        let mut state = q.state.lock();
        if q.closed.is_cancelled() {
            return Err(());
        }
        if state.bytes + cost > q.budget {
            q.release(&mut state);
            return Err(());
        }
        state.bytes += cost;
        q.global.total.fetch_add(cost, Ordering::SeqCst);
        self.tx.send(msg).map_err(|_| {
            state.bytes -= cost;
            q.global.total.fetch_sub(cost, Ordering::SeqCst);
        })
    }
}

impl OutRx {
    /// The next message queued, if there is one, without waiting.
    #[cfg(test)]
    pub(crate) fn try_next(&mut self) -> Option<Outbound> {
        self.rx.try_recv().ok()
    }

    /// The next message to write, or None once the connection should
    /// close: every sender is gone, or the queue ran over its budget.
    pub async fn recv(&mut self) -> Option<Outbound> {
        if self.over_budget() {
            return None;
        }
        let msg = tokio::select! {
            biased;
            _ = self.queued.closed.cancelled() => return None,
            msg = self.rx.recv() => msg?,
        };
        let q = &self.queued;
        let mut state = q.state.lock();
        if q.closed.is_cancelled() {
            // Its bytes were given back with the rest when it closed.
            return None;
        }
        state.bytes -= msg.cost();
        q.global.total.fetch_sub(msg.cost(), Ordering::SeqCst);
        Some(msg)
    }

    /// Whether the queue ran over its budget, or the server's.
    pub fn over_budget(&self) -> bool {
        self.queued.closed.is_cancelled()
    }

    /// Finishes once the queue runs over its budget: a writer stuck on a
    /// client that stopped reading waits on this as well, to stop at once.
    pub async fn overflowed(&self) {
        self.queued.closed.cancelled().await
    }
}

impl Drop for OutRx {
    fn drop(&mut self) {
        let q = &self.queued;
        // Whatever is still queued goes with the receiver, and nothing
        // more may be queued.
        q.release(&mut q.state.lock());
        q.global.queues.lock().remove(&q.id);
    }
}

#[derive(Default)]
struct Echo {
    /// The turn being recorded: its stream and when it started.
    talk: Option<(u32, Instant)>,
    /// Frames of the current turn, as received, and when.
    recording: Vec<(u32, Vec<u8>, Instant)>,
    /// The bytes of audio in `recording`.
    recorded: usize,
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
    /// Its place on the server's staff, as this login may use it: staff
    /// hear what their role can act on (sign-ups, reports).
    role: Option<ServerRole>,
    /// Whether this login may use staff rights at all (an app's token may
    /// not), for when the account is given a role or loses one.
    may_admin: bool,
    /// The device token this connection logged in with, if any.
    device: Option<i64>,
    /// Whether it is one of the person's own Hermod apps, not another
    /// app with an OAuth token.
    first_party: bool,
    /// The account's auth generation when it logged in: a password change,
    /// logging out everywhere or disabling the account moves it on, and
    /// ends this connection.
    auth_generation: i64,
    /// While the login is being checked one last time: what was sent to
    /// it meanwhile, to go out after `Welcome`.
    held: Option<Vec<String>>,
    tx: OutTx,
    echo: Echo,
}

/// Who a logged-in connection is, for checking it is still allowed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionInfo {
    pub conn: ConnId,
    pub user_id: i64,
    pub device: Option<i64>,
    pub auth_generation: i64,
    /// Its role as this login may use it.
    pub role: Option<ServerRole>,
    pub may_admin: bool,
    /// One of the person's own Hermod apps, not an OAuth app.
    pub first_party: bool,
}

/// Who logs in, for [`Hub::login`].
pub struct LoginInfo {
    pub id: i64,
    pub name: String,
    /// The account's role; used only if `may_admin`.
    pub role: Option<ServerRole>,
    pub may_admin: bool,
    pub device: Option<i64>,
    pub auth_generation: i64,
    /// One of the person's own Hermod apps, not an OAuth app.
    pub first_party: bool,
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
    /// Account id to its connections.
    ids: HashMap<i64, BTreeSet<ConnId>>,
    /// Per account id.
    waiting: HashMap<i64, Waiting>,
    /// What each connection was last told of its account being local to
    /// this server: whether it is, and whether the admins set it.
    told_local: HashMap<ConnId, (bool, bool)>,
}

/// A playback the caller should start with [`crate::play_echo`].
pub struct EchoPlayback {
    pub tx: OutTx,
    pub stream: u32,
    /// Each frame and when it came: played back at the same pace, as a
    /// frame may be 20 ms or longer, which the server cannot see.
    pub frames: Vec<(u32, Vec<u8>, Instant)>,
    pub cancel: Arc<AtomicBool>,
}

impl Hub {
    pub fn is_online(&self, conn: ConnId) -> bool {
        self.users.contains_key(&conn)
    }

    /// All connections of an account, by name.
    pub fn conns_of(&self, name: &str) -> Vec<ConnId> {
        self.names
            .get(&user_key(name))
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
        self.ids
            .get(&user_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn send(&mut self, conn: ConnId, msg: &ServerMessage) {
        if let Some(user) = self.users.get_mut(&conn) {
            match &mut user.held {
                // Not welcomed yet: it goes out after Welcome.
                Some(held) => held.push(msg.to_json()),
                // A full queue means the client is not keeping up: it is
                // closed rather than stall everyone else.
                None => {
                    let _ = user.tx.send(Outbound::Text(msg.to_json()));
                }
            }
        }
    }

    /// Lets a connection [`Hub::login`] added start: sends `welcome`,
    /// then what came for it meanwhile. False if it is gone already.
    pub fn welcome(&mut self, conn: ConnId, welcome: &[ServerMessage]) -> bool {
        let Some(user) = self.users.get_mut(&conn) else {
            return false;
        };
        let held = user.held.take().unwrap_or_default();
        for msg in welcome {
            let _ = user.tx.send(Outbound::Text(msg.to_json()));
        }
        for json in held {
            let _ = user.tx.send(Outbound::Text(json));
        }
        true
    }

    /// Every logged-in connection, for checking them against the database.
    pub fn sessions(&self) -> Vec<SessionInfo> {
        self.users
            .iter()
            .map(|(&conn, u)| SessionInfo {
                conn,
                user_id: u.id,
                device: u.device,
                auth_generation: u.auth_generation,
                role: u.role,
                may_admin: u.may_admin,
                first_party: u.first_party,
            })
            .collect()
    }

    /// Gives every connection of an account its role, as each login
    /// allows.
    pub fn set_role_account(&mut self, account: i64, role: Option<ServerRole>) {
        for conn in self.conns_of_id(account) {
            self.set_role(conn, role);
        }
    }

    /// Gives a connection its account's role, as its app's login allows,
    /// and tells the app when it changes. True if it did.
    pub fn set_role(&mut self, conn: ConnId, role: Option<ServerRole>) -> bool {
        let Some(user) = self.users.get_mut(&conn) else {
            return false;
        };
        let role = role.filter(|_| user.may_admin);
        if user.role == role {
            return false;
        }
        user.role = role;
        self.send(conn, &ServerMessage::AdminChanged { role });
        true
    }

    /// Moves a connection on to the account's new auth generation, after
    /// it changed the password itself: it stays logged in.
    pub fn set_auth_generation(&mut self, conn: ConnId, generation: i64) {
        if let Some(user) = self.users.get_mut(&conn) {
            user.auth_generation = generation;
        }
    }

    /// Ends one connection, telling it why.
    pub fn kick_conn(&mut self, conn: ConnId, message: &str) {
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

    /// Ends a session with a message of its own in place of an error:
    /// a suspension, which the app says in the person's own time.
    pub fn end_conn(&mut self, conn: ConnId, message: &ServerMessage) {
        self.send(conn, message);
        if let Some(user) = self.users.get(&conn) {
            let _ = user.tx.send(Outbound::Close);
        }
        self.disconnect(conn);
    }

    /// Notes what a connection is told at login of its account being
    /// local to this server, and says whether its welcome is to say
    /// so. It is not when the connection was told since it logged in:
    /// that waits behind the welcome and is the later word, so the
    /// welcome would say the same thing twice, or something older.
    pub fn told_local(&mut self, conn: ConnId, on: bool, locked: bool) -> bool {
        if !self.users.contains_key(&conn) || self.told_local.contains_key(&conn) {
            return false;
        }
        self.told_local.insert(conn, (on, locked));
        true
    }

    /// Tells a connection whether its account is local to this server,
    /// if that is not what it was last told. Says whether the account
    /// became local since: its rooms that other servers reach are then
    /// to be closed.
    pub fn tell_local(&mut self, conn: ConnId, on: bool, locked: bool) -> bool {
        if !self.users.contains_key(&conn) {
            return false;
        }
        let told = self.told_local.insert(conn, (on, locked));
        if told == Some((on, locked)) {
            return false;
        }
        self.send(conn, &ServerMessage::LocalAccount { on, locked });
        on && !told.is_some_and(|(was, _)| was)
    }

    /// Only the person's own apps receive private account controls.
    pub(crate) fn send_first_party(&mut self, user_id: i64, msg: &ServerMessage) {
        for conn in self.conns_of_id(user_id) {
            if self.users.get(&conn).is_some_and(|u| u.first_party) {
                self.send(conn, msg);
            }
        }
    }

    /// Sends to every connection of an account but `except`.
    pub fn send_account(&mut self, user_id: i64, except: Option<ConnId>, msg: &ServerMessage) {
        for conn in self.conns_of_id(user_id) {
            if Some(conn) != except {
                self.send(conn, msg);
            }
        }
    }

    /// Tells every connection the server is stopping and will be back in
    /// about `seconds`, and closes each once it has taken that. They stay
    /// listed until their sessions end. Gives how many were told.
    pub fn going_away(&mut self, seconds: u32) -> usize {
        let restarting = ServerMessage::Restarting { seconds }.to_json();
        for user in self.users.values_mut() {
            user.echo.cancel_playback();
            let _ = user.tx.send(Outbound::Text(restarting.clone()));
            let _ = user.tx.send(Outbound::GoingAway);
        }
        self.users.len()
    }

    /// [`Hub::going_away`] for one connection.
    pub fn going_away_conn(&mut self, conn: ConnId, seconds: u32) {
        if let Some(user) = self.users.get(&conn) {
            let _ = user.tx.send(Outbound::Text(
                ServerMessage::Restarting { seconds }.to_json(),
            ));
            let _ = user.tx.send(Outbound::GoingAway);
        }
    }

    /// Adds a logged-in connection. Other connections of the same account
    /// stay: people use the app on more than one device. Nothing goes out
    /// to it until [`Hub::welcome`].
    pub fn login(&mut self, tx: OutTx, who: LoginInfo) -> ConnId {
        self.next_conn += 1;
        let conn = self.next_conn;
        self.names
            .entry(user_key(&who.name))
            .or_default()
            .insert(conn);
        self.ids.entry(who.id).or_default().insert(conn);
        self.users.insert(
            conn,
            User {
                id: who.id,
                name: who.name,
                role: who.role.filter(|_| who.may_admin),
                may_admin: who.may_admin,
                device: who.device,
                first_party: who.first_party,
                auth_generation: who.auth_generation,
                held: Some(Vec::new()),
                tx,
                echo: Echo::default(),
            },
        );
        // Read notes go only where another of the account's devices is.
        let others = self.conns_of_id(who.id);
        if others.len() >= 2 {
            let told = ServerMessage::AccountConnections { others: true };
            self.send(conn, &told);
            if others.len() == 2 {
                for other in others.into_iter().filter(|c| *c != conn) {
                    self.send(other, &told);
                }
            }
        }
        conn
    }

    /// Removes a connection. Safe to call twice.
    pub fn disconnect(&mut self, conn: ConnId) {
        self.told_local.remove(&conn);
        let Some(mut user) = self.users.remove(&conn) else {
            return;
        };
        user.echo.cancel_playback();
        let key = user_key(&user.name);
        if let Some(set) = self.names.get_mut(&key) {
            set.remove(&conn);
            if set.is_empty() {
                self.names.remove(&key);
            }
        }
        if let Some(set) = self.ids.get_mut(&user.id) {
            set.remove(&conn);
            if set.is_empty() {
                self.ids.remove(&user.id);
            }
        }
        if let [last] = self.conns_of_id(user.id).as_slice() {
            self.send(*last, &ServerMessage::AccountConnections { others: false });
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

    /// Connections of staff who are online with at least role `least`,
    /// and the role of each.
    /// The name of the account a connection is logged in to.
    pub fn name_of(&self, conn: ConnId) -> Option<String> {
        self.users.get(&conn).map(|u| u.name.clone())
    }

    pub fn staff_conns(&self, least: ServerRole) -> Vec<(ConnId, ServerRole)> {
        self.users
            .iter()
            .filter_map(|(c, u)| u.role.filter(|r| *r >= least).map(|r| (*c, r)))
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
                echo.recorded = 0;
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
        user.echo.recorded = 0;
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
            && user.echo.recorded + up.payload.len() <= ECHO_MAX_BYTES
        {
            user.echo.recorded += up.payload.len();
            user.echo
                .recording
                .push((up.seq, up.payload, Instant::now()));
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
            .filter_map(|conn| self.echo_end(conn, Some("talk time limit reached")))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(n: usize) -> Outbound {
        Outbound::Text("x".repeat(n))
    }

    #[tokio::test]
    async fn queues_count_toward_the_servers_budget() {
        let global = SendBudget::new(1000);
        let (a, mut a_rx) = out_queue(10_000, &global);
        let (b, mut b_rx) = out_queue(10_000, &global);
        assert!(a.send(text(500)).is_ok());
        assert!(b.send(text(100)).is_ok());
        assert_eq!(global.queued(), 500 + 100 + 2 * QUEUED_OVERHEAD);
        // Over the server's budget: the fullest queue goes, not this one.
        assert!(b.send(text(400)).is_ok());
        assert!(a_rx.over_budget());
        assert!(a.send(text(1)).is_err());
        assert!(a_rx.recv().await.is_none());
        assert_eq!(global.queued(), 500 + 2 * QUEUED_OVERHEAD);
        // Taking messages off gives their bytes back.
        assert!(b_rx.recv().await.is_some());
        assert!(b_rx.recv().await.is_some());
        assert_eq!(global.queued(), 0);
        drop(a_rx);
        assert_eq!(global.queued(), 0, "nothing given back twice");
        // A queue that is the fullest itself is the one closed.
        assert!(b.send(text(2000)).is_err());
        assert!(b_rx.over_budget());
        drop(b_rx);
        assert_eq!(global.queued(), 0);
        assert!(global.queues.lock().is_empty());
    }

    #[tokio::test]
    async fn account_controls_skip_third_party_and_unrelated_staff_sessions() {
        let global = SendBudget::new(1 << 20);
        let mut hub = Hub::default();
        let mut receivers = Vec::new();
        for (id, first_party) in [(1, true), (1, false), (2, true)] {
            let (tx, rx) = out_queue(1 << 20, &global);
            let conn = hub.login(
                tx,
                LoginInfo {
                    id,
                    name: if id == 1 { "Kim" } else { "Ana" }.into(),
                    role: Some(ServerRole::Admin),
                    may_admin: first_party,
                    device: None,
                    auth_generation: 0,
                    first_party,
                },
            );
            hub.welcome(conn, &[]);
            receivers.push(rx);
        }
        // The second login has already told both of Kim's sessions.
        let peers = ServerMessage::AccountConnections { others: true };
        for rx in &mut receivers[..2] {
            assert!(matches!(rx.recv().await,Some(Outbound::Text(t)) if t==peers.to_json()));
        }
        let notice = ServerMessage::AccountControl {
            answer: Box::new(hermod_proto::wire::AccountResult::DeletionResult {
                decision: hermod_proto::control::settlement::DeletionResult::Canceled {
                    plan: hermod_proto::binding::Id::fresh(),
                },
            }),
        };
        hub.send_first_party(1, &notice);
        let end = ServerMessage::Notice {
            message: "end".into(),
        };
        hub.send_account(1, None, &end);
        hub.send_account(2, None, &end);
        assert!(matches!(receivers[0].recv().await,Some(Outbound::Text(t)) if t==notice.to_json()));
        for mut rx in receivers {
            assert!(matches!(rx.recv().await,Some(Outbound::Text(t)) if t==end.to_json()));
        }
    }

    #[tokio::test]
    async fn nothing_reaches_a_login_before_its_welcome() {
        let global = SendBudget::new(1 << 20);
        let (tx, mut rx) = out_queue(1 << 20, &global);
        let mut hub = Hub::default();
        let conn = hub.login(
            tx,
            LoginInfo {
                id: 1,
                name: "Kim".into(),
                role: Some(ServerRole::Admin),
                may_admin: false,
                device: None,
                auth_generation: 0,
                first_party: true,
            },
        );
        assert!(
            hub.staff_conns(ServerRole::Moderator).is_empty(),
            "no admin rights for this login"
        );
        hub.send_account(1, None, &ServerMessage::LinkWaiting);
        let welcome = ServerMessage::Notice {
            message: "welcome".into(),
        };
        assert!(hub.welcome(conn, std::slice::from_ref(&welcome)));
        let first = rx.recv().await;
        assert!(matches!(first, Some(Outbound::Text(t)) if t == welcome.to_json()));
        let second = rx.recv().await;
        assert!(
            matches!(second, Some(Outbound::Text(t)) if t == ServerMessage::LinkWaiting.to_json())
        );
        hub.disconnect(conn);
        assert!(!hub.welcome(conn, &[welcome]), "gone");
    }

    #[tokio::test]
    async fn a_login_is_told_once_that_its_account_is_local() {
        let global = SendBudget::new(1 << 20);
        let (tx, mut rx) = out_queue(1 << 20, &global);
        let mut hub = Hub::default();
        let conn = hub.login(
            tx,
            LoginInfo {
                id: 1,
                name: "Kim".into(),
                role: None,
                may_admin: false,
                device: None,
                auth_generation: 0,
                first_party: true,
            },
        );
        // Every connection is told while this one logs in. Its welcome
        // then leaves it out: the word already waits behind it.
        assert!(hub.tell_local(conn, true, false));
        assert!(!hub.told_local(conn, true, false));
        assert!(hub.welcome(conn, &[]));
        let local = ServerMessage::LocalAccount {
            on: true,
            locked: false,
        };
        assert!(matches!(rx.recv().await, Some(Outbound::Text(t)) if t == local.to_json()));
        // Nothing changed, so nothing more is said.
        assert!(!hub.tell_local(conn, true, false));
        hub.send_account(1, None, &ServerMessage::LinkWaiting);
        assert!(
            matches!(rx.recv().await, Some(Outbound::Text(t)) if t == ServerMessage::LinkWaiting.to_json())
        );
        // A login nobody told in between says it in its welcome.
        hub.disconnect(conn);
        let (tx, _rx) = out_queue(1 << 20, &global);
        let conn = hub.login(
            tx,
            LoginInfo {
                id: 1,
                name: "Kim".into(),
                role: None,
                may_admin: false,
                device: None,
                auth_generation: 0,
                first_party: true,
            },
        );
        assert!(hub.told_local(conn, true, false));
    }

    #[tokio::test]
    async fn a_queue_over_its_own_budget_wakes_its_writer() {
        let global = SendBudget::new(1 << 20);
        let (tx, rx) = out_queue(1000, &global);
        assert!(tx.send(text(500)).is_ok());
        let waiting = tokio::spawn(async move { rx.overflowed().await });
        assert!(tx.send(text(500)).is_err());
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("the writer was woken")
            .unwrap();
        assert_eq!(global.queued(), 0);
    }
}
