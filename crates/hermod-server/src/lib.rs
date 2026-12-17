//! Hermod relay server.
//!
//! Accounts and what the server keeps for them live in SQLite ([`db`]).
//! Each device keeps one logged-in connection: [`hub`] has what belongs to
//! the account, [`rooms`] the conversations on it. The server knows who is
//! in which room while connected, but cannot open anything kept in a room,
//! and stores the public group state needed to verify changes.
//! See the operator privacy inventory for the retained metadata.

#![forbid(clippy::disallowed_methods)]

pub mod accounts;
pub mod actions;
mod admin;
mod auth;
pub mod clock;
pub mod config;
pub mod crash;
pub mod db;
mod dues;
pub mod federation;
mod guests;
mod handoffs;
pub mod history;
pub mod hub;
pub mod keylog;
pub mod logging;
mod login_limits;
mod push;
mod quic;
pub mod report_words;
pub mod reports;
pub mod restart;
pub mod rooms;
pub mod settings;
mod throttle;
pub mod waiting;
pub mod web_api;

/// Said to an account that makes invite links or contact links faster
/// than it may.
pub(crate) const TOO_MANY_LINKS: &str = "You are making links too fast. Wait a few minutes.";

pub use auth::{CodeError, LoginStep, TotpSetup};
pub use web_api::WebPages;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

// No lock poisoning: a panic in one connection must not take the hub
// down for every other.
use parking_lot::Mutex;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::serve::ListenerExt;
use db::{Account, Db, TokenKind};
use futures_util::{SinkExt, StreamExt};
use hermod_proto::{
    AudioDown, ClientMessage, MARKS_NOTE, MAX_MARKS, MAX_VAULT, PROTOCOL_VERSION, RoomEvent,
    ServerMessage, address_key, split_address,
};
use hub::{ConnId, ECHO_DELAY, EchoPlayback, Hub, OutTx, Outbound, out_queue};
use rooms::Rooms;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::Instrument;

/// Name and version reported in `Welcome` and on the web pages: anyone
/// sees it, so it gives the version only, never which build or commit.
pub const SERVER_NAME: &str = concat!("Hermod ", env!("CARGO_PKG_VERSION"));

/// This build's version, such as `0.1.1-dev.57` (see hermod-build).
pub const VERSION: &str = env!("HERMOD_VERSION");

/// This build in full, for the server's own logs, crash reports and
/// `server status`: version, commit and protocol commit. Never sent to
/// clients or shown on the web pages.
pub const BUILD_INFO: &str = env!("HERMOD_BUILD_INFO");

/// How many bytes may wait to go out to one client before it is taken to
/// have stopped reading and is disconnected: room for a vault and a large
/// Fetch at once, many times over.
pub const SEND_BUDGET: usize = 8 * 1024 * 1024;

/// How many bytes may wait to go out to all clients together. Past this,
/// the connection with the most waiting is closed. Well under the memory
/// the systemd unit allows (`MemoryMax=1G`).
pub const TOTAL_SEND_BUDGET: usize = 256 * 1024 * 1024;

/// How long one write to a client may take before it is taken to have
/// stopped reading and is disconnected.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many incoming messages may wait to be handled. Reading stops while
/// they do, so a fast sender is slowed down instead of filling memory.
pub(crate) const INBOUND_QUEUE: usize = 8;

/// How long a closing connection has to send what is queued for it.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// How long a new connection has to log in.
pub(crate) const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Extra wait after a failed login, to slow down password guessing.
pub(crate) const LOGIN_FAILURE_DELAY: Duration = Duration::from_secs(1);

/// How often the server pings each client. Keeps idle connections alive
/// through nginx, whose default `proxy_read_timeout` is 60 seconds.
const PING_INTERVAL: Duration = Duration::from_secs(25);

/// A client that sends nothing, not even a pong, for this long is gone.
const IDLE_LIMIT: Duration = Duration::from_secs(90);

/// How often every logged-in connection is checked against the database:
/// an account disabled, deleted or given a new password, or a token
/// revoked, by the command line while the server runs, ends its
/// connections within this long. An admin added or removed is updated.
pub const SESSION_CHECK: Duration = Duration::from_secs(30);

/// Connections one account may have at once.
pub const MAX_CONNECTIONS: usize = 20;
/// How long a stopping server waits for its connections to take what is
/// queued for them and close, and for finished turns to be stored.
pub const STOP_WAIT: Duration = Duration::from_secs(5);
/// How long until a restarted server is back, as it tells the apps, unless
/// the config says otherwise (`[server] restart_seconds`).
pub const RESTART_SECONDS: u32 = 10;

/// Server settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// The domain this server is for, as in `kim@example.org`. Users and
    /// channels on this server are addressed with it.
    pub domain: String,
    /// Longest a single talk turn may last.
    pub max_talk: Duration,
    /// The highest voice quality in the conversations this server hosts.
    pub voice_quality: hermod_proto::moderation::VoiceQuality,
    /// The shortest packets of voice in the
    /// conversations this server hosts.
    pub voice_packet_ms: hermod_proto::moderation::PacketLength,
    /// Where clients connect, as published in the discovery document, for
    /// when the server lives on another host than the domain, such as
    /// `wss://hermod.example.org/ws` for `kim@example.org`. `None` means
    /// the host that served the discovery request.
    pub websocket_url: Option<String>,
    /// Send push notifications to devices that subscribe.
    pub push_enabled: bool,
    /// Contact URL sent to push services; `https://DOMAIN` when unset.
    pub push_contact: Option<String>,
    /// Allow push endpoints on local addresses and plain HTTP. Only for
    /// tests: otherwise users could make the server reach inside its own
    /// network.
    pub push_allow_local: bool,
    /// Which log lines carry the client's IP address.
    pub log_addresses: config::LogAddresses,
    /// QUIC, the clients' first choice; None for the WebSocket alone.
    pub quic: Option<QuicConfig>,
    /// Bytes that may wait to go out to one client ([`SEND_BUDGET`]).
    pub send_budget: usize,
    /// Bytes that may wait to go out to all clients together
    /// ([`TOTAL_SEND_BUDGET`]).
    pub total_send_budget: usize,
    /// Longest one write to a client may take ([`WRITE_TIMEOUT`]).
    pub write_timeout: Duration,
    /// How often logged-in connections are checked ([`SESSION_CHECK`]).
    pub session_check: Duration,
    /// What depends on the server's size. Its send queue sizes are the
    /// two budgets above.
    pub limits: config::LimitsSection,
    /// The most history the server keeps ([`config::HistorySection`]).
    pub history: hermod_proto::Retention,
    /// Bytes all stored voice may take.
    pub voice_total: u64,
    /// Bytes all stored text messages may take.
    pub text_total: u64,
    /// Days announcements wait for those who were not logged in.
    pub announcement_days: u32,
    /// Fresh keys and idle devices ([`config::KeysSection`]).
    pub keys: config::KeysSection,
    /// The message of the day from the config.
    pub motd: Option<String>,
    /// Who may make server invitations, and for how long.
    pub invites: config::InvitesSection,
    /// How long reports are kept, and how many one account may send.
    pub reports: config::ReportsSection,
    /// Who may make channels, how many and how big, and which everyone
    /// joins: the first values, until the owners change them.
    pub channels: hermod_proto::ChannelRules,
    /// How long until it is back, as a stopping server tells the apps
    /// ([`RESTART_SECONDS`]).
    pub restart_seconds: u32,
    /// Peers whose header naming the client is believed
    /// (`server.trusted_proxies`).
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// The header they name it in (`server.proxy_header`).
    pub proxy_header: config::ProxyHeader,
    /// Talking to other servers ([`config::FederationSection`]); off
    /// unless turned on.
    pub federation: config::FederationSection,
}

/// Where and how to take QUIC connections.
#[derive(Debug, Clone)]
pub struct QuicConfig {
    /// UDP address to listen on (port 0: any free one).
    pub bind: SocketAddr,
    /// The host clients reach it at, when not the WebSocket's host.
    pub host: Option<String>,
    /// Certificate chain and key (PEM), such as Let's Encrypt's. Without
    /// them the server makes its own and clients pin it.
    pub cert: Option<std::path::PathBuf>,
    pub key: Option<std::path::PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            domain: "localhost".into(),
            max_talk: Duration::from_secs(hermod_proto::DEFAULT_TALK_SECONDS),
            voice_quality: hermod_proto::moderation::VoiceQuality::High,
            voice_packet_ms: hermod_proto::moderation::PacketLength::Ms10,
            websocket_url: None,
            push_enabled: true,
            push_contact: None,
            push_allow_local: false,
            log_addresses: config::LogAddresses::Failures,
            quic: None,
            send_budget: SEND_BUDGET,
            total_send_budget: TOTAL_SEND_BUDGET,
            write_timeout: WRITE_TIMEOUT,
            session_check: SESSION_CHECK,
            limits: config::LimitsSection::default(),
            history: config::HistorySection::default().retention(),
            voice_total: config::HistorySection::default().voice_total_mb << 20,
            text_total: config::HistorySection::default().text_total_mb << 20,
            announcement_days: config::AnnouncementsSection::default().keep_days,
            keys: config::KeysSection::default(),
            motd: None,
            invites: config::InvitesSection::default(),
            reports: config::ReportsSection::default(),
            channels: hermod_proto::ChannelRules::default(),
            restart_seconds: RESTART_SECONDS,
            trusted_proxies: Vec::new(),
            proxy_header: config::ProxyHeader::default(),
            federation: config::FederationSection::default(),
        }
    }
}

impl Config {
    /// The client's address as it should appear in a log line: kept or
    /// replaced with `-`, as `logging.addresses` says. `failure` marks a
    /// failed login.
    pub fn log_addr<'a>(&self, addr: &'a str, failure: bool) -> &'a str {
        use config::LogAddresses::*;
        match (self.log_addresses, failure) {
            (All, _) | (Failures, true) => addr,
            _ => "-",
        }
    }

    /// Splits a person's name or `name@domain` address typed by a user
    /// into the name and, if it is on another server, that server's
    /// domain as typed, in lower case. A channel's address is refused.
    pub fn place(&self, raw: &str) -> Result<(String, Option<String>), String> {
        let (name, domain) = hermod_proto::typed_person(raw)?;
        Ok(self.placed(name, domain))
    }

    /// As [`Config::place`], for a channel: `#Name@domain`, or `#Name` or
    /// `Name` for one on this server. A person's address is refused.
    pub fn place_channel(&self, raw: &str) -> Result<(String, Option<String>), String> {
        let typed = hermod_proto::typed_channel(raw)?;
        Ok(self.placed(typed.name, typed.domain))
    }

    /// As [`Config::place_channel`], with what the sign in front says of
    /// a channel on this server: `&Name` lives on it only, `#Name` can
    /// be reached by other servers, and a bare `Name` is either.
    pub fn place_channel_reach(
        &self,
        raw: &str,
    ) -> Result<(String, Option<String>, Option<hermod_proto::Reach>), String> {
        let typed = hermod_proto::typed_channel(raw)?;
        let (name, domain) = self.placed(typed.name, typed.domain);
        Ok((name, domain, typed.reach))
    }

    fn placed(&self, name: &str, domain: Option<&str>) -> (String, Option<String>) {
        match domain {
            Some(domain) if !hermod_proto::same_domain(domain, &self.domain) => {
                (name.to_string(), Some(domain.to_ascii_lowercase()))
            }
            _ => (name.to_string(), None),
        }
    }

    /// Turns a person's name or `name@domain` address typed by a user
    /// into a name on this server, or explains why it is not one.
    pub fn local_name(&self, raw: &str) -> Result<String, String> {
        match self.place(raw)? {
            (_, Some(domain)) => Err(format!("{} is on another server ({domain}).", raw.trim())),
            (name, None) => Ok(name),
        }
    }

    /// As [`Config::local_name`], for a channel.
    pub fn local_channel(&self, raw: &str) -> Result<String, String> {
        match self.place_channel(raw)? {
            (_, Some(domain)) => Err(format!("{} is on another server ({domain}).", raw.trim())),
            (name, None) => Ok(name),
        }
    }
}

/// The running server's shared state. Public only so the web pages'
/// crate can hold it: its fields stay private, and what the pages may do
/// with it is in [`web_api`].
#[derive(Clone)]
pub struct AppState {
    hub: Arc<Mutex<Hub>>,
    rooms: Arc<Mutex<Rooms>>,
    db: Db,
    config: Arc<Config>,
    /// Log-in and sign-up attempts per client address.
    limits: Arc<login_limits::Limits>,
    /// Whether the web pages are served, for the discovery document.
    web_login: bool,
    /// Per-account limits on what costs others ([`throttle`]).
    throttle: Arc<throttle::Throttle>,
    /// The OPAQUE key, and logins between their steps.
    auth: Arc<auth::Auth>,
    push: Option<Arc<push::Push>>,
    /// Per room: held while a channel's admins or rules, or a
    /// conversation's history setting, are read, checked and stored, so
    /// two changes cannot both pass the version check.
    room_locks: Arc<rooms::RoomLocks>,
    /// Wakes the sweeper to send an announcement now: it alone sends
    /// them, so none goes out twice.
    announce_now: Arc<tokio::sync::Notify>,
    /// QUIC, once it is listening.
    quic: Arc<std::sync::OnceLock<quic::QuicInfo>>,
    /// What waits to go out to every connection together.
    send_budget: Arc<hub::SendBudget>,
    /// What owners change from the apps ([`settings`]), as last read.
    settings: Arc<parking_lot::RwLock<hermod_proto::ServerSettings>>,
    /// Stopping, and the connections to wait for then.
    stop: Arc<Stop>,
    /// The restart planned, as [`restart::watch`] last read it.
    restart: Arc<Mutex<Option<restart::Planned>>>,
    /// Wakes [`restart::watch`] to tell everyone of a plan made here.
    restart_now: Arc<tokio::sync::Notify>,
    /// Talking to other servers, where it is turned on.
    federation: Option<Arc<federation::Federation>>,
    /// The log of this server's accounts' keys ([`keylog`]).
    key_log: Arc<keylog::KeyLog>,
    /// Held from reading which accounts are local to telling their
    /// connections ([`actions::tell_local`], and a login's welcome): a
    /// reading taken before a change can then not reach them after it.
    local_telling: Arc<tokio::sync::Mutex<()>>,
    /// Publish the signed change to followers before a session check
    /// can observe Disable and disconnect its last open conversation.
    account_changes: Arc<tokio::sync::Mutex<()>>,
}

/// The server stopping: nothing new is let in once `stopping` is
/// cancelled, and `connections` says when the last one has closed.
#[derive(Default)]
struct Stop {
    stopping: tokio_util::sync::CancellationToken,
    connections: tokio_util::task::TaskTracker,
    /// Cancelled when a planned restart is due ([`restart::watch`]).
    planned: tokio_util::sync::CancellationToken,
}

/// Why [`serve_until`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// Its `stop` resolved: asked to, from outside.
    Asked,
    /// A restart planned ahead came due: whatever runs the server should
    /// start it again ([`restart::PLANNED_RESTART_EXIT`]).
    PlannedRestart,
}

/// A short random id for a connection's log lines (`conn{id=7f3a}`), so
/// they can be read together. Made up per connection: it says nothing of
/// the account.
fn log_id() -> String {
    hex::encode(rand::random::<[u8; 2]>())
}

/// Runs the server on an already bound listener until the process stops,
/// with the web pages if `web` is given: on that listener, or on their own
/// if they have one. Without them, their addresses are not found.
pub async fn serve_with(
    listener: TcpListener,
    config: Config,
    db: Db,
    web: Option<WebPages>,
) -> anyhow::Result<()> {
    serve_until(listener, config, db, web, std::future::pending())
        .await
        .map(|_| ())
}

impl AppState {
    /// What the connections and the tasks beside them share, around
    /// `db`: nothing runs yet.
    async fn open(config: Arc<Config>, db: Db, web_login: bool) -> anyhow::Result<AppState> {
        let push = if config.push_enabled {
            Some(Arc::new(push::Push::load(&db, &config).await?))
        } else {
            None
        };
        db.reconcile_authority(&config.domain).await?;
        // Only unused, unsigned directory entries can change domain.
        db.rehome_channel_rooms(&config.domain).await?;
        // Made the first time the server starts, and kept in the database.
        let auth = Arc::new(auth::Auth::new(db.opaque_key().await?));
        let settings = settings::load(&db, &config).await?;
        // Its first signing key is made the first time it starts: it
        // signs closures of its accounts, and federation's requests.
        let federation = if config.federation.enabled {
            Some(federation::Federation::open(&db, &config).await?)
        } else {
            federation::keys::load(&db, &config.federation, history::now()).await?;
            None
        };
        let key_log = Arc::new(keylog::KeyLog::open(&db, &config).await?);
        Ok(AppState {
            federation,
            key_log,
            settings: Arc::new(parking_lot::RwLock::new(settings)),
            auth,
            push,
            hub: Arc::new(Mutex::new(Hub::default())),
            rooms: Arc::new(Mutex::new(Rooms::default())),
            db,
            limits: Arc::default(),
            web_login,
            throttle: Arc::new(throttle::Throttle::new(&config.reports)),
            room_locks: Arc::default(),
            announce_now: Arc::default(),
            quic: Arc::default(),
            send_budget: hub::SendBudget::new(config.total_send_budget),
            stop: Arc::default(),
            restart: Arc::default(),
            restart_now: Arc::default(),
            local_telling: Arc::default(),
            account_changes: Arc::default(),
            config,
        })
    }
}

/// As [`serve_with`], until `stop` resolves; then the server stops
/// gracefully. It takes no new connections, tells every connection it is
/// restarting ([`ServerMessage::Restarting`]), ends talk turns in progress
/// as if their talkers had let go, closes each connection (a WebSocket
/// with code 1001, going away) once it has taken what was queued for it,
/// waiting at most [`STOP_WAIT`], stores the turns just ended, and closes
/// the database. It stops the same way when a restart planned ahead comes
/// due ([`restart`]), and says which it was.
pub async fn serve_until(
    listener: TcpListener,
    config: Config,
    db: Db,
    web: Option<WebPages>,
    stop: impl Future<Output = ()> + Send,
) -> anyhow::Result<Stopped> {
    let config = Arc::new(config);
    let state = AppState::open(config.clone(), db, web.is_some()).await?;
    // What runs beside the connections, ended when the server stops.
    let mut background = tokio::task::JoinSet::new();
    let recorder = history::start_recorder(&state);
    clock::load(&state.db).await?;
    background.spawn(history::sweeper(state.clone()));
    background.spawn(guests::sweeper(state.clone()));
    background.spawn(dues::sweeper(state.clone()));
    background.spawn(restart::watch(state.clone()));
    if let Some(federation) = state.federation.clone() {
        federation::Federation::start_hosting(&state, &mut background).await?;
        federation.start_following().await;
        background.spawn(federation.watch(state.clone()));
    }
    if let Some(q) = state.config.quic.clone() {
        // Without QUIC, clients still get in over the WebSocket.
        match quic::start(state.clone(), &q).await {
            Ok(info) => {
                if let Some(federation) = &state.federation {
                    federation.set_quic(hermod_proto::federation::FederationQuic {
                        port: info.port,
                        host: q.host.clone(),
                        cert_sha256: info.cert_sha256.clone(),
                    });
                }
                let _ = state.quic.set(info);
            }
            Err(e) => tracing::warn!("QUIC is off, clients will use the WebSocket: {e:#}"),
        }
    }

    let (sweeper_hub, sweeper_rooms) = (state.hub.clone(), state.rooms.clone());
    let sweeper_state = state.clone();
    background.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tick.tick().await;
            let max_talk = sweeper_state.max_talk();
            let released = {
                let mut rooms = sweeper_rooms.lock();
                rooms.expire_talks(max_talk);
                rooms.released(max_talk)
            };
            for held in released {
                let state = sweeper_state.clone();
                tokio::spawn(async move { rooms::release(&state, held).await });
            }
            let echo = max_talk.min(Duration::from_secs(hub::ECHO_SECONDS));
            let playbacks = sweeper_hub.lock().expire(echo);
            playbacks.into_iter().for_each(spawn_echo);
        }
    });

    let checker = state.clone();
    background.spawn(async move {
        let mut tick = tokio::time::interval(checker.config.session_check);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = check_sessions(&checker).await {
                tracing::warn!("checking logged-in connections: {e:#}");
            }
        }
    });

    let sweeper_db = state.db.clone();
    let sweeper_limits = state.limits.clone();
    let sweeper_throttle = state.throttle.clone();
    let sweeper_push = state.push.clone();
    let sweeper_logins = state.clone();
    background.spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            sweeper_limits.tidy();
            sweeper_throttle.tidy();
            sweeper_db.commits.tidy();
            sweeper_logins.tidy_logins();
            if let Some(push) = &sweeper_push {
                push.tidy();
            }
            if !clock::may_delete_by_time() {
                continue;
            }
            if let Err(e) = sweeper_db.sweep_tokens().await {
                tracing::warn!("dropping expired tokens: {e:#}");
            }
            if let Err(e) = sweeper_db.sweep().await {
                tracing::warn!("dropping old room commits and notes: {e:#}");
            }
        }
    });

    let mut app = Router::new()
        .route("/ws", get(ws_handler))
        .route("/.well-known/hermod", get(well_known));
    if state.federation.is_some() {
        app = app.merge(federation::routes());
    }
    let mut app = app.with_state(state.clone());
    // The web pages go beside /ws, or on a listener of their own. Where
    // they are not, their addresses are simply not found.
    let mut own_listener = None;
    if let Some(web) = web {
        let pages = (web.routes)(&state).with_state(state.clone());
        match web.listener {
            None => app = app.merge(pages),
            Some(listener) => own_listener = Some((listener, pages)),
        }
    }
    // Once stopping, the listeners take nothing new.
    let stopping = state.stop.stopping.clone();
    // Messages go out as they are written: a floor asked for or given,
    // and audio where it travels over the WebSocket, do not wait for
    // more to fill a packet (Nagle's algorithm).
    let no_delay = |stream: &mut tokio::net::TcpStream| {
        let _ = stream.set_nodelay(true);
    };
    let main = axum::serve(
        listener.tap_io(no_delay),
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stopping.clone().cancelled_owned());
    let listening = async move {
        match own_listener {
            None => main.await?,
            Some((listener, pages)) => {
                let pages = axum::serve(
                    listener,
                    pages.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(stopping.cancelled_owned());
                tokio::try_join!(main.into_future(), pages.into_future())?;
            }
        }
        anyhow::Ok(())
    };
    tokio::pin!(listening);
    let why = tokio::select! {
        // The listeners only end by failing.
        ended = &mut listening => return ended.map(|()| Stopped::Asked),
        _ = stop => Stopped::Asked,
        _ = state.stop.planned.cancelled() => Stopped::PlannedRestart,
    };

    let seconds = state.config.restart_seconds;
    state.stop.stopping.cancel();
    // Turns in progress end as if their talkers had let go, so the others
    // hear them end and what was said is kept.
    state.rooms.lock().end_talks();
    let told = state.hub.lock().going_away(seconds);
    tracing::info!(
        connections = told,
        restart_seconds = seconds,
        "stopping: told the connections, waiting for them to close"
    );
    state.stop.connections.close();
    let closed = async {
        state.stop.connections.wait().await;
        let _ = listening.await;
        // The turns just ended are stored: with the connections gone,
        // nothing more comes.
        state.rooms.lock().drop_recorder();
        let _ = recorder.await;
    };
    if tokio::time::timeout(STOP_WAIT, closed).await.is_err() {
        tracing::warn!("stopping: some connections did not close in time");
    }
    background.shutdown().await;
    if let Some(federation) = &state.federation {
        federation.flush_counts().await;
    }
    state.db.close().await;
    tracing::info!("stopped");
    Ok(why)
}

/// Checks every logged-in connection against the database, for changes
/// made where the running server could not see them (the command line):
/// connections whose account is gone, disabled or has moved its auth
/// generation on, or whose device token is gone, are ended; staff roles
/// given or taken are updated.
async fn check_sessions(state: &AppState) -> anyhow::Result<()> {
    let sessions = state.hub.lock().sessions();
    if sessions.is_empty() {
        // People of other servers may still be in a channel this one
        // hosts, on their server's link.
        return actions::enforce(state).await;
    }
    let mut ids: Vec<i64> = sessions.iter().map(|s| s.user_id).collect();
    ids.sort_unstable();
    ids.dedup();
    let tokens: Vec<i64> = sessions.iter().filter_map(|s| s.device).collect();
    let accounts = {
        let _publishing = state.account_changes.lock().await;
        state.db.accounts_by_ids(&ids).await?
    };
    let live = state.db.live_tokens(&tokens).await?;
    let mut new_admins = false;
    {
        let mut hub = state.hub.lock();
        // A connection that changed while the database was read is
        // left to the next check. Changing the password gives the
        // connection that did it the account's new generation: held
        // against what it had a moment ago, that device would be
        // logged out with the others.
        let now: std::collections::HashMap<_, _> =
            hub.sessions().into_iter().map(|s| (s.conn, s)).collect();
        for s in sessions {
            if now.get(&s.conn) != Some(&s) {
                continue;
            }
            match accounts.get(&s.user_id) {
            Some(a) if !a.disabled && a.auth_generation == s.auth_generation => {
                if s.device.is_some_and(|d| !live.contains(&d)) {
                    hub.kick_conn(s.conn, "This device was logged out.");
                } else if a.role.filter(|_| s.may_admin) != s.role {
                    new_admins |= hub.set_role(s.conn, a.role) && a.role.is_some();
                }
            }
            _ => hub.kick_conn(
                s.conn,
                "You were logged out: the account was disabled or deleted, its password was changed, or an Admin logged you out. Log in again.",
            ),
        }
        }
    }
    // New staff get what their role sees, as at login.
    if new_admins {
        admin::broadcast_state(state).await;
    }
    // Suspensions, restrictions and warnings from the command line.
    actions::enforce(state).await
}

/// Discovery document. Clients fetch
/// `https://DOMAIN/.well-known/hermod` to learn where the server for a
/// domain lives, so users only need to type their address. `web_login`
/// says whether the web pages, and with them logging in through the
/// browser, are there; without them `web` and `oauth` are null.
async fn well_known(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let websocket = websocket_url(&state.config, &headers);
    let web = state.web_login.then(|| web_base(&state.config, &headers));
    // Other servers keep the document for as long as this says: an hour,
    // so a key taken out of use is not trusted for long anywhere.
    let cache = state.federation.as_ref().map(|_| {
        [(
            axum::http::header::CACHE_CONTROL,
            format!("max-age={}", federation::DOCUMENT_MAX_AGE),
        )]
    });
    let document = axum::Json(serde_json::json!({
        "domain": state.config.domain,
        "websocket": websocket,
        "protocol": PROTOCOL_VERSION,
        "server": SERVER_NAME,
        "name": state.settings().name,
        "signups": state.db.signup_mode().await.unwrap_or_default(),
        "push_key": state.push.as_ref().map(|p| p.public_key().to_string()),
        "web": web,
        "web_login": state.web_login,
        "quic": state.quic.get().map(|q| serde_json::json!({
            "port": q.port,
            "host": state.config.quic.as_ref().and_then(|c| c.host.clone()),
            "cert_sha256": q.cert_sha256,
        })),
        "oauth": web.as_ref().map(|base| format!("{base}/.well-known/oauth-authorization-server")),
        "federation": state.federation.as_ref().map(|f| f.info()),
    }));
    (cache, document)
}

/// Where the web pages and the API are: the WebSocket's host, over HTTP(S).
pub fn web_base(config: &Config, headers: &HeaderMap) -> String {
    let ws = websocket_url(config, headers);
    let Ok(mut url) = url::Url::parse(&ws) else {
        return ws;
    };
    let scheme = if url.scheme() == "ws" {
        "http"
    } else {
        "https"
    };
    if url.set_scheme(scheme).is_err() {
        return ws;
    }
    url.origin().ascii_serialization()
}

/// Where clients connect: `websocket_url` from the config, or else the
/// WebSocket on whatever host served this request.
pub fn websocket_url(config: &Config, headers: &HeaderMap) -> String {
    match &config.websocket_url {
        Some(url) => url.clone(),
        None => {
            let host = headers
                .get("host")
                .and_then(|h| h.to_str().ok())
                .unwrap_or(&config.domain);
            format!("wss://{host}/ws")
        }
    }
}

fn spawn_echo(playback: EchoPlayback) {
    tokio::spawn(play_echo(playback));
}

/// Plays a recorded turn back to its talker at real-time pace, as the
/// contact Echo. The frames go back exactly as they came in, so this keeps
/// working once audio is end-to-end encrypted: the talker can decrypt their
/// own frames.
async fn play_echo(
    EchoPlayback {
        tx,
        stream,
        frames,
        cancel,
    }: EchoPlayback,
) {
    tokio::time::sleep(ECHO_DELAY).await;
    if cancel.load(Ordering::SeqCst) {
        return;
    }
    let text = |msg: ServerMessage| Outbound::Text(msg.to_json());
    if tx
        .send(text(ServerMessage::EchoStarted { stream }))
        .is_err()
    {
        return;
    }
    // As it came: the gaps between frames are how long each plays.
    let start = tokio::time::Instant::now();
    let first = frames.first().map(|(_, _, at)| *at);
    for (seq, payload, at) in frames {
        if let Some(first) = first {
            tokio::time::sleep_until(start + at.saturating_duration_since(first)).await;
        }
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        if tx
            .send(Outbound::Binary(
                AudioDown {
                    stream,
                    seq,
                    payload,
                }
                .encode()
                .into(),
            ))
            .is_err()
        {
            return;
        }
    }
    let _ = tx.send(text(ServerMessage::EchoEnded {
        stream,
        reason: None,
    }));
}

/// The client's address. Behind a reverse proxy the TCP peer is the proxy
/// itself, so the address it names in `header` is used instead, and only
/// when the peer is in `trusted` (`server.trusted_proxies`).
///
/// A list (`X-Forwarded-For`, `Forwarded`) is read from the right: each
/// proxy adds the address it heard from there, and anything to the left
/// of the first untrusted address could be made up by the client. That
/// address is the client's. If every hop is trusted, the leftmost one is;
/// at a hop that is hidden or not an address, the proxy that named it is.
pub(crate) fn client_addr(
    peer: SocketAddr,
    headers: &HeaderMap,
    trusted: &[ipnet::IpNet],
    header: config::ProxyHeader,
) -> String {
    let peer_ip = peer.ip().to_canonical();
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(&ip.to_canonical()));
    let values: Vec<&str> = headers
        .get_all(header.name())
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if values.is_empty() {
        return peer_ip.to_string();
    }
    if !is_trusted(&peer_ip) {
        if peer_ip.is_loopback() {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    "a proxy on this machine sends {}, but server.trusted_proxies does not name it: every client counts as the proxy's address",
                    header.name()
                )
            });
        }
        return peer_ip.to_string();
    }
    // Several header lines make one list, in order.
    let hops = values.iter().flat_map(|v| v.split(','));
    let hop_ip = |hop: &str| -> Option<IpAddr> {
        let hop = hop.trim();
        match header {
            config::ProxyHeader::XRealIp | config::ProxyHeader::XForwardedFor => hop.parse().ok(),
            config::ProxyHeader::Forwarded => hop
                .parse::<forwarded_header_value::ForwardedStanza>()
                .ok()?
                .forwarded_for_ip(),
        }
    };
    let hops: Vec<&str> = match header {
        // One address only: a second one could only be the client's.
        config::ProxyHeader::XRealIp => values.last().copied().into_iter().collect(),
        _ => hops.filter(|h| !h.trim().is_empty()).collect(),
    };
    let mut client = peer_ip;
    for hop in hops.into_iter().rev() {
        let Some(ip) = hop_ip(hop) else { break };
        client = ip.to_canonical();
        if !is_trusted(&client) {
            break;
        }
    }
    client.to_string()
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let addr = state.client_addr(peer, &headers);
    // Room for MLS GroupInfos of large channels; audio frames are small.
    let span = tracing::info_span!("conn", id = %log_id());
    // One frame may not be bigger than a whole message.
    ws.max_message_size(MAX_WS_MESSAGE)
        .max_frame_size(MAX_WS_MESSAGE)
        .on_upgrade(move |socket| handle_socket(state, socket, addr).instrument(span))
}

/// The biggest WebSocket message, and frame, a client may send.
const MAX_WS_MESSAGE: usize = 1024 * 1024;

async fn handle_socket(state: AppState, socket: WebSocket, addr: String) {
    // A stopping server waits for this connection to close.
    let _serving = state.stop.connections.token();
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = out_queue(state.config.send_budget, &state.send_budget);
    let write_timeout = state.config.write_timeout;

    let writer = async move {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.tick().await; // the first tick is immediate
        // The server is stopping: the close says so (1001, going away).
        let mut going_away = false;
        loop {
            let msg = tokio::select! {
                out = rx.recv() => match out {
                    Some(Outbound::Text(s)) => Message::Text(s.into()),
                    Some(Outbound::Binary(b)) => Message::Binary(b),
                    Some(Outbound::GoingAway) => {
                        going_away = true;
                        break;
                    }
                    Some(Outbound::Close) | None => break,
                },
                _ = ping.tick() => Message::Ping(Default::default()),
            };
            // A client that stops reading fills the socket's buffers; it is
            // let go rather than waited on for ever, and at once if its
            // queue runs over meanwhile.
            let sent = tokio::select! {
                sent = tokio::time::timeout(write_timeout, sink.send(msg)) => sent,
                _ = rx.overflowed() => {
                    tracing::info!("closing a connection that stopped reading");
                    return;
                }
            };
            match sent {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break,
                Err(_) => {
                    tracing::info!("closing a connection that stopped reading");
                    return;
                }
            }
        }
        if rx.over_budget() {
            tracing::info!("closing a connection that stopped reading");
            return;
        }
        if going_away {
            let close = Message::Close(Some(CloseFrame {
                code: close_code::AWAY,
                reason: "the server is restarting".into(),
            }));
            let _ = tokio::time::timeout(write_timeout.min(STOP_WAIT), sink.send(close)).await;
        }
        let _ = tokio::time::timeout(write_timeout, sink.close()).await;
    };
    let writer = tokio::spawn(writer.in_current_span());

    let (in_tx, inbound) = mpsc::channel::<Inbound>(INBOUND_QUEUE);
    let reader = tokio::spawn(async move {
        while let Some(Ok(msg)) = stream.next().await {
            let item = match msg {
                Message::Text(text) => Inbound::Text(text.to_string()),
                Message::Binary(bytes) => Inbound::Binary(bytes.to_vec(), Instant::now()),
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => Inbound::Alive,
            };
            if in_tx.send(item).await.is_err() {
                break;
            }
        }
    });
    run_session(state, addr, inbound, tx, writer, Some(IDLE_LIMIT), None).await;
    // Whatever ended the session, stop reading: the socket goes with it.
    reader.abort();
}

/// What came in on a connection, whatever carries it. The channel ends
/// when the connection does.
pub(crate) enum Inbound {
    Text(String),
    /// Audio, and when it was read off the connection.
    Binary(Vec<u8>, Instant),
    /// A ping or pong: the peer is still there.
    Alive,
}

/// One device's connection, from login to the end, over any transport:
/// what comes in arrives on `inbound`, what goes out is queued on `tx`
/// for the `writer` task. With `idle`, a connection silent that long is
/// dropped (QUIC has its own idle timeout). `pre_login` is the place the
/// connection holds among those not logged in yet, let go at login.
pub(crate) async fn run_session(
    state: AppState,
    addr: String,
    mut inbound: mpsc::Receiver<Inbound>,
    tx: OutTx,
    mut writer: tokio::task::JoinHandle<()>,
    idle: Option<Duration>,
    pre_login: Option<quic::PreLoginSlot>,
) {
    let stopping = state.stop.stopping.clone();
    // A connection not logged in when the server stops is closed as going
    // away; it has no session to keep.
    let first = tokio::select! {
        first = tokio::time::timeout(LOGIN_TIMEOUT, inbound.recv()) => first,
        _ = stopping.cancelled() => return finish_with(tx, writer, Outbound::GoingAway).await,
    };
    let first = match first {
        Ok(Some(Inbound::Text(text))) => ClientMessage::from_json(&text),
        Ok(_) => return finish(tx, writer).await,
        Err(_) => {
            let _ = tx.send(Outbound::Text(
                ServerMessage::Error {
                    message: "Login timed out. Try again.".into(),
                }
                .to_json(),
            ));
            return finish(tx, writer).await;
        }
    };
    let first = match first {
        Ok(msg) => msg,
        Err(e) => {
            let _ = tx.send(Outbound::Text(
                ServerMessage::Error {
                    message: e.to_string(),
                }
                .to_json(),
            ));
            return finish(tx, writer).await;
        }
    };

    if let ClientMessage::DeletionReceipt { protocol, proof } = first {
        let answer = if protocol == PROTOCOL_VERSION && state.limits.allow(&addr) {
            state.db.deletion_result(proof).await.ok().flatten()
        } else {
            None
        };
        let message = match answer {
            Some(answer) => ServerMessage::AccountControl {
                answer: Box::new(answer),
            },
            None => ServerMessage::Error {
                message: "No deletion receipt is available.".into(),
            },
        };
        let _ = tx.send(Outbound::Text(message.to_json()));
        return finish(tx, writer).await;
    }
    let Some(LoggedIn {
        fresh,
        conn,
        user_id,
        name,
        device_token,
        key_device,
        may_admin,
        first_party,
    }) = (tokio::select! {
        logged_in = login(&state, first, &tx, &addr, &mut inbound) => logged_in,
        _ = stopping.cancelled() => return finish_with(tx, writer, Outbound::GoingAway).await,
    })
    else {
        return finish(tx, writer).await;
    };
    drop(pre_login);
    // The account is named only at debug; the connection's id ties the
    // other lines to this one.
    tracing::info!(
        user = crate::who!(&name),
        addr = state.config.log_addr(&addr, false),
        "logged in"
    );
    if stopping.is_cancelled() {
        // Logged in just as the server began to stop: told like the rest.
        state
            .hub
            .lock()
            .going_away_conn(conn, state.config.restart_seconds);
    }

    // Conversations happen on this same connection.
    let challenge = hermod_proto::keys::random_challenge();
    let room_conn = {
        let mut rooms = state.rooms.lock();
        let room_conn = rooms.connect(
            rooms::Sink::Device(tx.clone()),
            address_key(&name, &state.config.domain),
            user_id,
            key_device.clone(),
        );
        rooms.send(
            room_conn,
            &RoomEvent::Ready {
                challenge: challenge.to_vec(),
            },
        );
        room_conn
    };
    // However the session ends, a panic in it too, the connection leaves
    // the hub and its rooms, and any floor it holds.
    let left = scopeguard::guard((), {
        let state = state.clone();
        move |()| {
            if let Some(federation) = &state.federation {
                federation.left(room_conn);
            }
            state.rooms.lock().disconnect(room_conn);
            state.hub.lock().disconnect(conn);
        }
    });

    let staff_login = hermod_proto::binding::Id::fresh();
    let mut writer_done = false;
    loop {
        let msg = tokio::select! {
            msg = next_inbound(&mut inbound, idle) => match msg {
                Some(msg) => msg,
                None => break,
            },
            // Kicked (the queue was closed), or the socket broke.
            _ = &mut writer => {
                writer_done = true;
                break;
            }
        };
        if !state.hub.lock().is_online(conn) {
            break; // the account was disabled
        }
        // Every message counts, not just room requests, and all the
        // account's connections together.
        if let Inbound::Text(_) = &msg
            && !state.throttle.request(user_id)
        {
            state.hub.lock().send(
                conn,
                &ServerMessage::Error {
                    message: "You are sending too fast. Slow down.".into(),
                },
            );
            continue;
        }
        match msg {
            Inbound::Text(text) => match ClientMessage::from_json(&text) {
                Ok(ClientMessage::Room {
                    request: hermod_proto::RoomRequest::Group { .. },
                }) if !first_party => {
                    state.hub.lock().send(
                        conn,
                        &ServerMessage::Error {
                            message: "Use a linked device for channel changes.".into(),
                        },
                    );
                }
                Ok(ClientMessage::Room { request }) => {
                    // A room another server hosts is that server's.
                    let request =
                        federation::route_room(&state, room_conn, user_id, &challenge, request)
                            .await;
                    if let Some(request) = request {
                        rooms::handle(&state, room_conn, user_id, may_admin, &challenge, request)
                            .await
                    }
                }
                Ok(msg) => {
                    let session = Session {
                        fresh,
                        staff_login,
                        conn,
                        user_id,
                        addr: &addr,
                        name: &name,
                        device_token,
                        key_device: key_device.as_deref(),
                        may_admin,
                        first_party,
                    };
                    handle_message(&state, &session, msg).await
                }
                Err(e) => state.hub.lock().send(
                    conn,
                    &ServerMessage::Error {
                        message: e.to_string(),
                    },
                ),
            },
            Inbound::Binary(bytes, read) => {
                // Faster than anyone talks: dropped. A burst after a
                // stall, as the network hands over what it held, is not.
                if state.throttle.frame(user_id)
                    && !state.hub.lock().audio(conn, &bytes)
                    && !state
                        .federation
                        .as_ref()
                        .is_some_and(|f| f.audio(&state, room_conn, &bytes))
                {
                    state.rooms.lock().audio(room_conn, &bytes, read);
                }
            }
            Inbound::Alive => {}
        }
    }

    drop(left);
    tracing::info!("disconnected");
    if writer_done {
        // We closed (a kick): let the client answer the close before the
        // socket goes, or it may lose what was sent just before.
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while inbound.recv().await.is_some() {}
        })
        .await;
    } else {
        finish(tx, writer).await
    }
}

/// The next thing in, or None once the connection is over or idle too long.
async fn next_inbound(
    inbound: &mut mpsc::Receiver<Inbound>,
    idle: Option<Duration>,
) -> Option<Inbound> {
    match idle {
        Some(limit) => tokio::time::timeout(limit, inbound.recv())
            .await
            .ok()
            .flatten(),
        None => inbound.recv().await,
    }
}

/// Closes a connection once what is queued for it is sent, or after
/// [`CLOSE_WAIT`] if the client is not taking it.
async fn finish(tx: OutTx, writer: tokio::task::JoinHandle<()>) {
    finish_with(tx, writer, Outbound::Close).await
}

/// [`finish`], closing as `close` says: [`Outbound::Close`], or
/// [`Outbound::GoingAway`] from a server that is stopping.
async fn finish_with(tx: OutTx, mut writer: tokio::task::JoinHandle<()>, close: Outbound) {
    let _ = tx.send(close);
    drop(tx);
    if tokio::time::timeout(CLOSE_WAIT, &mut writer).await.is_err() {
        writer.abort();
    }
}

/// Who a logged-in connection is.
#[derive(Clone, Copy)]
pub(crate) struct Session<'a> {
    fresh: Option<db::deletion::Fresh>,
    pub(crate) staff_login: hermod_proto::binding::Id,
    pub(crate) conn: ConnId,
    pub(crate) user_id: i64,
    /// The client's address, for the limits on password attempts.
    pub(crate) addr: &'a str,
    pub(crate) name: &'a str,
    pub(crate) device_token: Option<i64>,
    pub(crate) key_device: Option<&'a str>,
    /// Whether this login may use admin rights (an app's token may not).
    pub(crate) may_admin: bool,
    /// Logged in by a Hermod app itself, with the password, a one-time
    /// link or the device token it got that way; not by another app with
    /// an OAuth token, which may not change the account ([`app_may`]).
    pub(crate) first_party: bool,
}

/// Whether another app, logged in with an OAuth token, may send `msg`.
/// Such apps may talk: rooms, Echo, push and their own logout. What
/// changes or reads the account itself (its keys, devices, vault, recovery
/// copy, inbox and linking new devices) stays with the person's own
/// Hermod apps. Every message is listed, so a new one must be placed.
fn app_may(msg: &ClientMessage) -> bool {
    match msg {
        ClientMessage::LoginStart { .. }
        | ClientMessage::LoginFinish { .. }
        | ClientMessage::LoginCode { .. }
        | ClientMessage::TokenLogin { .. }
        | ClientMessage::SignupStart { .. }
        | ClientMessage::SignupFinish { .. }
        | ClientMessage::ForgetDevice { device: None }
        | ClientMessage::EndLogin
        | ClientMessage::PushSubscribe { .. }
        | ClientMessage::PushUnsubscribe
        | ClientMessage::EchoStart
        | ClientMessage::EchoEnd
        | ClientMessage::Report { .. }
        | ClientMessage::Room { .. } => true,
        // Needs the admin scope as well, checked on its own.
        ClientMessage::Admin(_) => true,
        ClientMessage::SetIdentity { .. }
        | ClientMessage::SetDevice { .. }
        | ClientMessage::SetDeviceList { .. }
        | ClientMessage::VaultGet
        | ClientMessage::VaultPut { .. }
        | ClientMessage::MarksGet
        | ClientMessage::MarksPut { .. }
        | ClientMessage::MarksNote { .. }
        | ClientMessage::RecoveryGet
        | ClientMessage::RecoveryPut { .. }
        | ClientMessage::InboxAck { .. }
        | ClientMessage::LinkStart { .. }
        | ClientMessage::LinkFetch
        | ClientMessage::LinkAnswer { .. }
        | ClientMessage::SetKeep { .. }
        | ClientMessage::SetLocalAccount { .. }
        // Who may send the account a contact request is the account's.
        | ClientMessage::ContactTickets { .. }
        | ClientMessage::SetProfile { .. }
        | ClientMessage::Block { .. }
        | ClientMessage::BotRequest { .. }
        | ClientMessage::ForgetDevice { device: Some(_) }
        | ClientMessage::ListDevices
        | ClientMessage::DeletionReceipt {..}
        | ClientMessage::LoginLink
        | ClientMessage::ChangePasswordStart { .. }
        | ClientMessage::ChangePasswordFinish { .. }
        | ClientMessage::Security { .. }
        // Which reports the account made is the account's own.
        | ClientMessage::ReportWithdraw { .. }
        | ClientMessage::SentReports
        | ClientMessage::ChannelLimits
        | ClientMessage::AccountControl { .. }
        | ClientMessage::Invite { .. } => false,
    }
}

async fn handle_message(state: &AppState, session: &Session<'_>, msg: ClientMessage) {
    if let Err(e) = handle_inner(state, session, msg).await {
        tracing::error!("account request: {e:#}");
        state.hub.lock().send(
            session.conn,
            &ServerMessage::Error {
                message: "server error".into(),
            },
        );
    }
}

// `return Ok(send(..))` reads best here: reply, then stop.
#[allow(clippy::unit_arg)]
async fn handle_inner(
    state: &AppState,
    session: &Session<'_>,
    msg: ClientMessage,
) -> anyhow::Result<()> {
    let Session {
        fresh,
        staff_login,
        conn,
        user_id,
        addr,
        name,
        device_token,
        key_device,
        may_admin,
        first_party,
    } = *session;
    let db = &state.db;
    let send = |msg: ServerMessage| state.hub.lock().send(conn, &msg);
    let error = |message: &str| ServerMessage::Error {
        message: message.to_string(),
    };
    if !first_party && !app_may(&msg) {
        return Ok(send(error(
            "Apps you allowed from the web cannot change your account's keys, devices or saved data. Use a Hermod app you logged in to yourself.",
        )));
    }
    match msg {
        ClientMessage::AccountControl { action } => match *action {
            hermod_proto::wire::AccountRequest::ReviewIdentity {
                operation,
                mode,
                cursor,
            } => {
                match db
                    .identity_review(session, &state.config.domain, mode, operation)
                    .await
                    .ok()
                    .and_then(|review| review.page(cursor))
                {
                    Some(page) => send(ServerMessage::AccountControl {
                        answer: Box::new(hermod_proto::wire::AccountResult::IdentityReview {
                            page: Box::new(page),
                        }),
                    }),
                    None => send(error(
                        "Log in again and review your channels before changing keys.",
                    )),
                }
            }
            hermod_proto::wire::AccountRequest::StageIdentity {
                proof,
                continuation,
            } => {
                match Box::pin(db.stage_identity(
                    session,
                    &state.config.domain,
                    &proof,
                    &continuation,
                ))
                .await
                {
                    Ok(approval) => send(ServerMessage::AccountControl {
                        answer: Box::new(hermod_proto::wire::AccountResult::IdentityStaged {
                            approval,
                        }),
                    }),
                    Err(_) => send(error("Review your channels before changing keys.")),
                }
            }
            hermod_proto::wire::AccountRequest::ReplaceIdentity { change } => {
                let _publishing = state.account_changes.lock().await;
                match Box::pin(state.key_log.change_identity(session, &change)).await {
                    Ok(result) => {
                        state.hub.lock().kick_others(user_id,conn,
                            "This account's keys were changed on another device. Log in again and link this device.");
                        let old_connections = state.rooms.lock().retire_identity(user_id);
                        if let Some(links) = &state.federation {
                            for id in old_connections {
                                links.left(id);
                            }
                        }
                        let event = result.deliver(state);
                        send(ServerMessage::AccountControl {
                            answer: Box::new(hermod_proto::wire::AccountResult::IdentityRetired {
                                event,
                            }),
                        });
                        send_devices(state, user_id).await?;
                    }
                    Err(_) => send(error(
                        "Could not change keys. Check the saved result before trying again.",
                    )),
                }
            }
            hermod_proto::wire::AccountRequest::IdentityReceipt { operation, consent } => {
                match db
                    .identity_receipt(user_id, &state.config.domain, operation, consent)
                    .await
                {
                    Ok(event) => send(ServerMessage::AccountControl {
                        answer: Box::new(hermod_proto::wire::AccountResult::IdentityRetired {
                            event,
                        }),
                    }),
                    Err(_) => send(error("No matching key change was found.")),
                }
            }
            hermod_proto::wire::AccountRequest::CheckRetirement { query } => {
                match state.retirement(query, false).await {
                    Ok(answer) => send(ServerMessage::AccountControl {
                        answer: Box::new(hermod_proto::wire::AccountResult::Retirement { answer }),
                    }),
                    Err(_) => send(error("Could not check whether the channel ended.")),
                }
            }
            hermod_proto::wire::AccountRequest::Acknowledge { notice, revision } => {
                if let Some(next) = db.next_notice(user_id, Some((notice, revision))).await? {
                    state.hub.lock().send_first_party(user_id, &next);
                }
            }
            action => {
                let Some(fresh) = fresh else {
                    return Ok(send(error(
                        "Log in with your password again to review account deletion.",
                    )));
                };
                let _publishing = state.account_changes.lock().await;
                match db.settlement(state, user_id, fresh, action).await {
                    Ok(Some(answer)) => {
                        let deleted = matches!(
                            answer,
                            hermod_proto::wire::AccountResult::DeletionResult {
                                decision:
                                    hermod_proto::control::settlement::DeletionResult::Deleted { .. }
                            }
                        );
                        let message = ServerMessage::AccountControl {
                            answer: Box::new(answer),
                        };
                        if deleted {
                            {
                                let mut hub = state.hub.lock();
                                hub.kick_others(user_id, conn, "Your account was deleted.");
                                hub.end_conn(conn, &message);
                            }
                            admin::broadcast_state(state).await;
                        } else {
                            send(message)
                        }
                    }
                    Ok(None) => send(error(
                        "Log in again and review your channels before deleting your account.",
                    )),
                    Err(_) => send(error(
                        "Account settlement is incomplete. Review your channels again.",
                    )),
                }
            }
        },
        // Handled by the connection loop, which keeps the room budget.
        ClientMessage::Room { .. } => {}
        ClientMessage::EchoStart => state.hub.lock().echo_start(conn),
        ClientMessage::SetProfile { data } => {
            // Sealed and signed on the account's devices: the server only
            // keeps it, as it is, within the size limit.
            if data.len() > hermod_proto::MAX_PROFILE {
                return Ok(send(error("That profile is too large.")));
            }
            db.set_profile(user_id, &data).await?;
            send(ServerMessage::ProfileSaved);
        }
        ClientMessage::Block { who, blocked } => {
            let (person, value) = match who {
                hermod_proto::BlockTarget::Person(address) => {
                    let (name, domain) = split_address(&address);
                    let domain = match domain {
                        Some(domain) => hermod_proto::validate_domain(domain).ok(),
                        None => Some(state.config.domain.clone()),
                    };
                    let (Some(domain), false) = (domain, name.is_empty() || name.contains('@'))
                    else {
                        return Ok(send(error("That is not an address.")));
                    };
                    let address = hermod_proto::address_key(name, &domain);
                    if address == hermod_proto::address_key(session.name, &state.config.domain) {
                        return Ok(send(error("You cannot block yourself.")));
                    }
                    (true, address)
                }
                hermod_proto::BlockTarget::Domain(domain) => {
                    let Ok(domain) = hermod_proto::validate_domain(&domain) else {
                        return Ok(send(error("That is not a server's domain.")));
                    };
                    if domain == state.config.domain {
                        return Ok(send(error("You cannot block your own server.")));
                    }
                    (false, domain)
                }
            };
            if !db.set_blocked(user_id, person, &value, blocked).await? {
                return Ok(send(error(&format!(
                    "You can block at most {} people and servers.",
                    hermod_proto::MAX_BLOCKED
                ))));
            }
            let (people, domains) = db.blocked(user_id).await?;
            state.hub.lock().send_account(
                user_id,
                None,
                &ServerMessage::Blocked { people, domains },
            );
        }
        ClientMessage::BotRequest { bot, about } => {
            if bot {
                let about = about.trim();
                if about.is_empty() {
                    return Ok(send(error(
                        "Describe what the bot does and who runs it, for the Admins.",
                    )));
                }
                if about.chars().count() > hermod_proto::MAX_BOT_ABOUT {
                    return Ok(send(error("That description is too long.")));
                }
                db.ask_bot(user_id, about).await?;
            } else {
                db.drop_bot(user_id).await?;
            }
            crate::admin::tell_bot_state(state, user_id).await;
            if bot && let Ok((false, true)) = db.bot_state(user_id).await {
                let name = db
                    .account_by_id(user_id)
                    .await?
                    .map(|a| a.username)
                    .unwrap_or_default();
                crate::admin::announce_bot_request(state, &name);
            }
            crate::admin::broadcast_state(state).await;
        }
        ClientMessage::SetKeep { keep } => {
            db.set_keep(user_id, keep).await?;
            // The person's other devices show it too.
            state
                .hub
                .lock()
                .send_account(user_id, None, &ServerMessage::Keep { keep });
        }
        ClientMessage::SetLocalAccount { on } => {
            let (was, locked) = db.local_account(user_id).await?;
            if locked {
                // Only they change it back.
                send(ServerMessage::Error {
                    message: format!(
                        "The Admins of {} made this account local to the server. Only they can change that.",
                        state.config.domain
                    ),
                });
                return Ok(());
            }
            if was != on {
                db.set_local_account(user_id, on, false).await?;
            }
            // Every device of the account is told, and the rooms it has
            // open that another server reaches are closed.
            actions::tell_local(state).await?;
            // Said again to the device that asked if nothing changed, so
            // it always gets an answer.
            if was == on {
                send(ServerMessage::LocalAccount { on, locked: false });
            }
        }
        ClientMessage::ContactTickets { request } => {
            use hermod_proto::{ContactTicketAnswer, ContactTicketRequest};
            let scope = db::contact_scope(user_id);
            let answer = match request {
                ContactTicketRequest::Create {
                    hash,
                    label,
                    expires_in,
                    uses,
                } => {
                    let Some((label, expires_at)) =
                        db::ticket_terms(&hash, label, expires_in, uses)
                    else {
                        return Ok(send(error("That contact link cannot be made.")));
                    };
                    if !state.throttle.ticket(user_id) {
                        return Ok(send(error(TOO_MANY_LINKS)));
                    }
                    let by = hermod_proto::address_key(name, &state.config.domain);
                    let made = db
                        .create_ticket(&scope, &hash, &by, label.as_deref(), expires_at, uses)
                        .await?;
                    match made {
                        Some(id) => ContactTicketAnswer::Created { id, hash },
                        None => {
                            return Ok(send(error(&format!(
                                "You have {} open contact links, the most an account can have. Revoke one first.",
                                hermod_proto::MOST_CONTACT_TICKETS
                            ))));
                        }
                    }
                }
                ContactTicketRequest::List => ContactTicketAnswer::List {
                    tickets: db.tickets(&scope, None).await?,
                },
                ContactTicketRequest::Revoke { id: Some(id) } => ContactTicketAnswer::Revoked {
                    count: u32::from(db.revoke_ticket(&scope, id, None).await?),
                },
                ContactTicketRequest::Revoke { id: None } => ContactTicketAnswer::Revoked {
                    count: db.revoke_tickets(&scope).await?,
                },
                // The ticket is seen here once, and goes nowhere. The
                // sender is kept with it, so it is an address and no
                // longer than one: an account cannot fill the table
                // with whatever it sends in its place.
                ContactTicketRequest::Use { ticket, from } => {
                    if !sender_address(&from) {
                        return Ok(send(error("That is not the address of a sender.")));
                    }
                    ContactTicketAnswer::Checked {
                        refused: db.use_contact_ticket(user_id, &ticket, &from).await?.err(),
                        from,
                    }
                }
            };
            send(ServerMessage::ContactTickets { answer });
        }
        ClientMessage::EchoEnd => {
            if let Some(playback) = state.hub.lock().echo_end(conn, None) {
                spawn_echo(playback);
            }
        }
        ClientMessage::PushSubscribe {
            endpoint,
            p256dh,
            auth,
        } => {
            if let Some(problem) =
                push_subscribe(state, device_token, &endpoint, &p256dh, &auth).await
            {
                send(problem);
            }
        }
        ClientMessage::PushUnsubscribe => {
            if let Some(id) = device_token {
                db.remove_push(id).await?;
            }
            send(ServerMessage::Notice {
                message: "Push notifications are off on this device.".into(),
            });
        }
        ClientMessage::SetIdentity {
            identity,
            device,
            device_list,
        } => {
            if !identity.verify() {
                return Ok(send(error("Those keys are not valid.")));
            }
            // A certificate and device list that come with the keys are
            // checked against them now and kept with them, in one go.
            let account = address_key(name, &state.config.domain);
            if let Some(cert) = &device
                && (key_device != Some(cert.device.as_str())
                    || cert.address != account
                    || !cert.verify(&identity.identity_key))
            {
                return Ok(send(error(
                    "Something went wrong (that certificate is not for this device, or not signed by these keys). Try again.",
                )));
            }
            let list = match &device_list {
                Some(list) => {
                    if list.list.len() > hermod_proto::keys::MAX_DEVICE_LIST {
                        return Ok(send(error("That device list is too large.")));
                    }
                    let Some(opened) = list
                        .open(&identity.identity_key)
                        .filter(|l| l.address == account)
                    else {
                        return Ok(send(error(
                            "Something went wrong (that device list is not signed by these keys). Try again.",
                        )));
                    };
                    Some((opened.version, list))
                }
                None => None,
            };
            if !state
                .key_log
                .publish_identity(user_id, name, &identity, device.as_ref(), list)
                .await?
            {
                if let Some(now) = db.identity(user_id).await? {
                    send(ServerMessage::IdentityChanged { identity: now });
                }
                return Ok(());
            }
            state.hub.lock().send_account(
                user_id,
                Some(conn),
                &ServerMessage::IdentityChanged { identity },
            );
            send_devices(state, user_id).await?;
        }
        ClientMessage::SetDevice { cert } => {
            let _publishing = state.account_changes.lock().await;
            let Some(device) = key_device else {
                return Ok(send(error("Log in on this device first.")));
            };
            let Some(identity) = db.identity(user_id).await? else {
                return Ok(send(error(
                    "Something went wrong (publish the account's keys first). Try again.",
                )));
            };
            if cert.device != device
                || cert.address != address_key(name, &state.config.domain)
                || !cert.verify(&identity.identity_key)
            {
                return Ok(send(error(
                    "Something went wrong (that certificate is not for this device, or not signed by this account). Try again.",
                )));
            }
            db.set_device_cert(device, user_id, &cert).await?;
            send_devices(state, user_id).await?;
        }
        ClientMessage::SetDeviceList { list } => {
            let _publishing = state.account_changes.lock().await;
            // Kept as it came: the server only checks that the account's
            // identity key signed it, for this account, and that it is
            // newer than the one it has, so an old list is never put back.
            let Some(identity) = db.identity(user_id).await? else {
                return Ok(send(error(
                    "Something went wrong (publish the account's keys first). Try again.",
                )));
            };
            if list.list.len() > hermod_proto::keys::MAX_DEVICE_LIST {
                return Ok(send(error("That device list is too large.")));
            }
            let Some(opened) = list
                .open(&identity.identity_key)
                .filter(|l| l.address == address_key(name, &state.config.domain))
            else {
                return Ok(send(error(
                    "Something went wrong (that device list is not signed by this account). Try again.",
                )));
            };
            // Not newer: another device got there first. Everyone gets
            // what is kept, and this device makes its change again.
            if state
                .key_log
                .set_device_list(user_id, name, opened.version, &list)
                .await?
            {
                dues::devices_changed(state, user_id, &opened.address, &list).await?;
            }
            send_devices(state, user_id).await?;
        }
        ClientMessage::RecoveryGet => {
            let data = db.recovery(user_id).await?;
            send(ServerMessage::Recovery { data });
        }
        ClientMessage::RecoveryPut { data } => {
            // 24 nonce bytes, 32 secret bytes and a 16-byte tag.
            if data.len() > 128 {
                return Ok(send(error("That key backup is too large.")));
            }
            db.set_recovery(user_id, &data).await?;
        }
        ClientMessage::VaultGet => {
            let (version, data) = db.vault(user_id).await?;
            send(ServerMessage::Vault { version, data });
        }
        ClientMessage::VaultPut { version, data } => {
            if data.len() > MAX_VAULT {
                return Ok(send(error("Your saved data is too large.")));
            }
            match db.put_vault(user_id, version, &data).await? {
                Ok(version) => {
                    send(ServerMessage::VaultSaved { version });
                    state.hub.lock().send_account(
                        user_id,
                        Some(conn),
                        &ServerMessage::VaultChanged { version },
                    );
                }
                Err((version, data)) => send(ServerMessage::VaultConflict { version, data }),
            }
        }
        ClientMessage::MarksGet => {
            let (version, data) = db.marks(user_id).await?;
            send(ServerMessage::Marks { version, data });
        }
        ClientMessage::MarksNote { data } => {
            if data.len() != MARKS_NOTE {
                return Ok(send(error("A read note must be 256 bytes.")));
            }
            // A note is a hint the marks bring later anyway: past the
            // limit it is dropped, with nothing said.
            if state.throttle.marks_note(user_id) {
                state.hub.lock().send_account(
                    user_id,
                    Some(conn),
                    &ServerMessage::MarksNote { data },
                );
            }
        }
        ClientMessage::MarksPut { version, data } => {
            if data.len() > MAX_MARKS {
                return Ok(send(error("Your read marks are too large.")));
            }
            if !state.throttle.marks(user_id) {
                return Ok(send(error(
                    "Your devices are saving what you read too often. Wait a minute.",
                )));
            }
            match db.put_marks(user_id, version, &data).await? {
                Ok(version) => {
                    send(ServerMessage::MarksSaved { version });
                    state.hub.lock().send_account(
                        user_id,
                        Some(conn),
                        &ServerMessage::MarksChanged { version },
                    );
                }
                Err((version, data)) => send(ServerMessage::MarksConflict { version, data }),
            }
        }
        ClientMessage::InboxAck { id } => db.ack_inbox(user_id, id).await?,
        ClientMessage::LinkStart { message } => {
            if message.len() > 256 {
                return Ok(send(error("That device link request is too large.")));
            }
            state.hub.lock().link_start(conn, message);
        }
        ClientMessage::LinkFetch => {
            // The hub's lock must be let go before replying.
            let waiting = state.hub.lock().link_fetch(conn);
            match waiting {
                Some(message) => send(ServerMessage::LinkPending { message }),
                None => send(error(
                    "No new device is waiting to be linked. Log in on it first.",
                )),
            }
        }
        ClientMessage::LinkAnswer { message, sealed } => {
            if message.len() > 256 || sealed.len() > 256 {
                return Ok(send(error("That device link request is too large.")));
            }
            if !state.hub.lock().link_answer(conn, message, sealed) {
                send(error(
                    "The new device is no longer waiting. Start again on it.",
                ));
            }
        }
        ClientMessage::Admin(_) if !may_admin => send(error(
            "This app is not allowed to do admin tasks. Approve it again and allow admin access.",
        )),
        ClientMessage::Admin(request) => {
            match admin::apply(state, user_id, request, Some(staff_login)).await {
                Ok(admin::Answer::Review(review)) => send(*review),
                Ok(admin::Answer::Deleted(message, receipt)) => {
                    send(*receipt);
                    send(ServerMessage::Notice { message });
                    admin::broadcast_state(state).await;
                }
                Ok(admin::Answer::Done(message)) => {
                    send(ServerMessage::Notice { message });
                    // All staff online, this one included, get the new state.
                    admin::broadcast_state(state).await;
                }
                Ok(admin::Answer::State) => {
                    let account = db.account_by_id(user_id).await?;
                    let role = account
                        .as_ref()
                        .and_then(|a| a.role)
                        .unwrap_or(hermod_proto::ServerRole::Moderator);
                    let name = account.map(|a| a.username).unwrap_or_default();
                    send(admin::admin_state(state, role, &name).await?)
                }
                Ok(admin::Answer::Detail(detail)) => send(ServerMessage::CaseDetail { detail }),
                Ok(admin::Answer::Channels(channels)) => {
                    send(ServerMessage::ServerChannels { channels })
                }
                Ok(admin::Answer::PairTicket { hash, expires_at }) => {
                    send(ServerMessage::PairTicketCreated { hash, expires_at })
                }
                Err(message) => send(error(&message)),
            }
        }
        ClientMessage::Report { report } => {
            // A refusal names the report, so that the app knows which
            // one to keep as a draft. An id that is none is not echoed.
            let named =
                hermod_proto::report::valid_report_id(&report.id).then(|| report.id.clone());
            match reports::make(state, user_id, name, report).await? {
                Ok((id, added_to)) => send(ServerMessage::ReportSent { id, added_to }),
                Err(reason) => match named {
                    Some(id) => send(ServerMessage::ReportRefused { id, reason }),
                    None => send(error(&reason)),
                },
            }
        }
        ClientMessage::ReportWithdraw { id } => {
            match reports::withdraw(state, user_id, &id).await? {
                Ok(()) => send(ServerMessage::ReportWithdrawn { id }),
                Err(message) => send(error(&message)),
            }
        }
        ClientMessage::SentReports => send(ServerMessage::SentReports {
            reports: reports::sent(state, user_id).await?,
        }),
        ClientMessage::ChannelLimits => {
            // Its own channels on this server, of each kind, and how
            // many it may have: the staff have no limit.
            let rules = state.settings().channels;
            let role = db.account_by_id(user_id).await?.and_then(|a| a.role);
            let (public, private) = db.channels_made(user_id).await?;
            let own = db.private_channels_most(user_id).await?;
            let most = |most: u32| if role.is_some() { 0 } else { most };
            send(ServerMessage::ChannelLimits {
                public: hermod_proto::ChannelPool {
                    allowed: hermod_proto::ChannelRules::can_create_public(role),
                    used: public,
                    most: 0,
                },
                private: hermod_proto::ChannelPool {
                    allowed: rules.private.allow(role),
                    used: private,
                    most: most(own.unwrap_or(rules.private_per_account)),
                },
            })
        }
        ClientMessage::ForgetDevice { device: Some(id) } if Some(id) != device_token => {
            if !accounts::forget_device(
                state,
                user_id,
                id,
                "This device was logged out from another of your devices.",
            )
            .await?
            {
                send(error("That device was already logged out."));
            }
            // Its certificate went with it.
            send_devices(state, user_id).await?;
            let devices = accounts::devices(db, user_id, device_token).await?;
            send(ServerMessage::DeviceList { devices });
        }
        ClientMessage::LoginLink => {
            // As the account page's login link: once, within minutes.
            let token = db.issue_token(user_id, db::TokenKind::Link, "").await?;
            tracing::info!(user = crate::who!(session.name), "made a login link");
            send(ServerMessage::LoginToken {
                token,
                seconds: db::LINK_SECONDS as u32,
            });
        }
        ClientMessage::ListDevices => {
            let devices = accounts::devices(db, user_id, device_token).await?;
            send(ServerMessage::DeviceList { devices });
        }
        ClientMessage::ChangePasswordStart {
            login,
            registration,
        } => {
            let Some(account) = db.account_by_id(user_id).await? else {
                return Ok(send(error("This account no longer exists.")));
            };
            // Kept for this connection's next message.
            let key = format!("password change {conn}");
            match accounts::change_password_start(
                state,
                addr,
                &account,
                Some(&key),
                &login,
                &registration,
            )
            .await
            {
                Ok((_, login, registration)) => send(ServerMessage::PasswordChallenge {
                    login,
                    registration,
                }),
                Err(accounts::PasswordError::Internal(e)) => return Err(e),
                Err(e) => send(error(&e.to_string())),
            }
        }
        ClientMessage::ChangePasswordFinish { login, record } => {
            let Some(account) = db.account_by_id(user_id).await? else {
                return Ok(send(error("This account no longer exists.")));
            };
            let this = accounts::ThisConnection { conn, device_token };
            let key = format!("password change {conn}");
            match accounts::change_password_finish(
                state,
                addr,
                &account,
                Some(this),
                &key,
                &login,
                &record,
            )
            .await
            {
                Ok(device_token) => {
                    send(ServerMessage::PasswordChanged { device_token });
                    // The other devices are logged out, with their
                    // certificates: this one signs a list without them,
                    // and the members of its rooms take them out.
                    send_devices(state, user_id).await?;
                }
                Err(accounts::PasswordError::Internal(e)) => return Err(e),
                Err(e) => send(error(&e.to_string())),
            }
        }
        ClientMessage::Security { request } => {
            let Some(account) = db.account_by_id(user_id).await? else {
                return Ok(send(error("This account no longer exists.")));
            };
            match accounts::security(state, addr, &account, request).await? {
                Ok(events) => events
                    .into_iter()
                    .for_each(|event| send(ServerMessage::Security { event })),
                Err(message) => send(error(&message)),
            }
        }
        ClientMessage::Invite { request } => {
            let admin = may_admin
                && db
                    .account_by_id(user_id)
                    .await?
                    .is_some_and(|a| a.is_admin());
            let who = accounts::Inviter { user_id, admin };
            match accounts::invite(state, who, request).await? {
                Ok(answer) => send(answer),
                Err(message) => send(error(&message)),
            }
        }
        ClientMessage::ForgetDevice { .. } => {
            if let Some(id) = key_device {
                db.forget_device(id, user_id).await?;
                send_devices(state, user_id).await?;
            }
            match device_token {
                Some(id) => {
                    db.revoke_token(id).await?;
                    state
                        .hub
                        .lock()
                        .kick_device(user_id, id, "This device is logged out.");
                }
                None => send(ServerMessage::Notice {
                    message: "This device is logged out.".into(),
                }),
            }
        }
        ClientMessage::EndLogin => {
            // Only the login goes: the device's certificate stays, so
            // what is sent meanwhile is still sealed to it.
            if let Some(id) = device_token {
                db.end_login(id).await?;
                state
                    .hub
                    .lock()
                    .kick_device(user_id, id, "You were logged out.");
            }
        }
        ClientMessage::DeletionReceipt { .. }
        | ClientMessage::LoginStart { .. }
        | ClientMessage::LoginFinish { .. }
        | ClientMessage::LoginCode { .. }
        | ClientMessage::TokenLogin { .. }
        | ClientMessage::SignupStart { .. }
        | ClientMessage::SignupFinish { .. } => send(error("Already logged in.")),
    }
    Ok(())
}

/// Tells all of an account's devices what its devices are now.
async fn send_devices(state: &AppState, user_id: i64) -> anyhow::Result<()> {
    let devices = state.db.device_certs(user_id).await?;
    let device_list = state.db.device_list(user_id).await?;
    state.hub.lock().send_account(
        user_id,
        None,
        &ServerMessage::Devices {
            devices,
            device_list,
        },
    );
    Ok(())
}

/// Stores a push subscription for the device this connection logged in
/// with, and says how it went. It only ever hears about the inbox.
async fn push_subscribe(
    state: &AppState,
    device_token: Option<i64>,
    endpoint: &str,
    p256dh: &str,
    auth: &str,
) -> Option<ServerMessage> {
    let error = |message: &str| {
        Some(ServerMessage::Error {
            message: message.to_string(),
        })
    };
    let Some(push) = &state.push else {
        return error("This server does not send push notifications.");
    };
    let Some(token_id) = device_token else {
        return error("Stay logged in on this device to get push notifications.");
    };
    let (p256dh, auth) = match push.check(endpoint, p256dh, auth) {
        Ok(keys) => keys,
        Err(problem) => return error(&problem),
    };
    // Nothing to say when it worked: a phone sends this each time it
    // starts, often woken in the background.
    match state.db.set_push(token_id, endpoint, &p256dh, &auth).await {
        Ok(()) => None,
        Err(e) => {
            tracing::error!("storing a push subscription: {e:#}");
            error("server error")
        }
    }
}

struct LoggedIn {
    fresh: Option<db::deletion::Fresh>,
    conn: ConnId,
    user_id: i64,
    name: String,
    /// The device token this connection logged in with or was given.
    device_token: Option<i64>,
    /// The app install's device id, once registered.
    key_device: Option<String>,
    may_admin: bool,
    first_party: bool,
}

/// Checks a password login (`LoginStart` and the messages after it) or
/// `TokenLogin`, or makes the account `SignupStart` asks for and logs it
/// in. Later steps of a login come in on `inbound`. Returns the session,
/// or `None` after sending the client an error.
async fn login(
    state: &AppState,
    first: ClientMessage,
    tx: &OutTx,
    addr: &str,
    inbound: &mut mpsc::Receiver<Inbound>,
) -> Option<LoggedIn> {
    let reject = |message: String| {
        let _ = tx.send(Outbound::Text(ServerMessage::Error { message }.to_json()));
    };
    let (protocol, key_device) = match &first {
        ClientMessage::LoginStart {
            protocol,
            key_device,
            ..
        }
        | ClientMessage::TokenLogin {
            protocol,
            key_device,
            ..
        }
        | ClientMessage::SignupStart {
            protocol,
            key_device,
            ..
        } => (*protocol, key_device.clone()),
        _ => {
            reject("Log in first.".into());
            return None;
        }
    };
    if let Some(id) = &key_device
        && !hermod_proto::valid_key_device(id)
    {
        reject("that device id is not valid".into());
        return None;
    }
    if protocol != PROTOCOL_VERSION {
        reject(format!(
            "This server uses protocol version {PROTOCOL_VERSION} and your app uses {protocol}. Update the app or the server."
        ));
        return None;
    }

    // Check who it is: (account, device label to issue a token for, device
    // token already in use).
    // What the login may do: a password login everything, a token what it
    // was given.
    let mut scopes = db::ALL_SCOPES.to_string();
    // Whether it is the person's own Hermod app, not another app with an
    // OAuth token; and whether it may take over a device id another device
    // token holds (a login with the password or a one-time link may).
    let (mut first_party, mut take_over) = (true, true);
    let password = matches!(first, ClientMessage::LoginStart { .. });
    let (mut account, device, mut device_token): (Account, Option<String>, Option<i64>) =
        match first {
            ClientMessage::LoginStart {
                username,
                request,
                device,
                ..
            } => {
                match auth::connection_login(state, tx, addr, inbound, &username, &request).await {
                    Some(account) => (account, device, None),
                    None => return None,
                }
            }
            ClientMessage::SignupStart {
                username,
                request,
                invite,
                note,
                device,
                ..
            } => {
                let asked = accounts::Signup {
                    username: &username,
                    note: &note,
                    invite: invite.as_deref(),
                };
                match auth::connection_signup(state, tx, addr, inbound, &asked, &request).await {
                    Some(account) => (account, device, None),
                    None => return None,
                }
            }
            ClientMessage::TokenLogin { token, device, .. } => {
                let found = match state.db.use_token(&token, TokenKind::Device).await {
                    // The person's own Hermod app, approved in the browser
                    // with the account scope: like a one-time link, the
                    // token is used up and the login gets a device token,
                    // as a password login would.
                    Ok(Some(found)) if found.app && found.allows("account") => {
                        if let Err(e) = state.db.revoke_token(found.token_id).await {
                            tracing::error!("token login: {e:#}");
                            reject("server error".into());
                            return None;
                        }
                        // Admin only if the approval gave it: an app that
                        // did not ask for it, or an account that was not an
                        // admin when it approved, does not get it now.
                        let scopes = if found.allows("admin") {
                            db::ALL_SCOPES.to_string()
                        } else {
                            "read talk".to_string()
                        };
                        let found = db::TokenUse {
                            scopes,
                            app: false,
                            ..found
                        };
                        Some((found, device, false))
                    }
                    Ok(Some(found)) => Some((found, None, true)),
                    Ok(None) => match state.db.use_token(&token, TokenKind::Link).await {
                        Ok(found) => found.map(|f| (f, device, false)),
                        Err(e) => {
                            tracing::error!("token login: {e:#}");
                            // Not "no longer valid": clients forget a
                            // login they are told that about.
                            reject("server error".into());
                            return None;
                        }
                    },
                    Err(e) => {
                        tracing::error!("token login: {e:#}");
                        reject("server error".into());
                        return None;
                    }
                };
                match found {
                    Some((found, _, _)) if !found.allows("talk") => {
                        reject(
                            "This app is not allowed to talk. Approve it again and allow talking."
                                .into(),
                        );
                        return None;
                    }
                    Some((found, _, _)) if found.account.suspension(history::now()).is_some() => {
                        let _ = tx.send(Outbound::Text(
                            ServerMessage::Suspended {
                                until: found.account.suspended_until,
                                reason: found.account.suspended_reason.clone(),
                            }
                            .to_json(),
                        ));
                        return None;
                    }
                    Some((found, device, is_device)) => {
                        scopes = found.scopes.clone();
                        first_party = !found.app;
                        take_over = !is_device;
                        // A link token is used up: only a device token stays.
                        let existing = is_device.then_some(found.token_id);
                        (found.account, device, existing)
                    }
                    None => {
                        tracing::warn!(
                            addr = state.config.log_addr(addr, true),
                            "failed token login"
                        );
                        tokio::time::sleep(LOGIN_FAILURE_DELAY).await;
                        reject("that login link or saved login is no longer valid; log in with your password".into());
                        return None;
                    }
                }
            }
            _ => unreachable!(),
        };

    // Before a token is issued for it: a login that will be refused must
    // not leave one behind. Checked again under the hub's lock below.
    let most = state.config.limits.connections_per_account;
    let too_many =
        || format!("This account is already connected in {most} places. Log out somewhere first.");
    if state.hub.lock().conns_of_id(account.id).len() >= most {
        reject(too_many());
        return None;
    }

    let mut new_token = None;
    if let Some(label) = device {
        let label = if label.trim().is_empty() {
            "App".to_string()
        } else {
            label
        };
        match state
            .db
            .issue_token(account.id, TokenKind::Device, &label)
            .await
        {
            Ok(token) => {
                if let Ok(Some(found)) = state.db.use_token(&token, TokenKind::Device).await {
                    device_token = Some(found.token_id);
                    // A device approved through the browser keeps what it
                    // was approved for: not admin, unless that was.
                    if scopes != db::ALL_SCOPES
                        && let Err(e) = state.db.set_token_scopes(found.token_id, &scopes).await
                    {
                        tracing::error!("token login: {e:#}");
                    }
                }
                new_token = Some(token);
            }
            Err(e) => tracing::error!("issuing a device token: {e:#}"),
        }
    }

    let loaded = async {
        anyhow::Ok((
            state.db.identity(account.id).await?,
            state.db.device_certs(account.id).await?,
            state.db.inbox(account.id).await?,
            history::current_motd(state).await?,
            state.db.keep(account.id).await?,
            history::waiting_announcements(state, account.id).await?,
            state.db.bot_state(account.id).await?,
            state.db.blocked(account.id).await?,
        ))
    };
    // The token just issued, if this login is refused after all: it would
    // only be left lying about.
    let drop_new_token = || async {
        if new_token.is_some()
            && let Some(id) = device_token
            && let Err(e) = state.db.revoke_token(id).await
        {
            tracing::error!("revoking an unused device token: {e:#}");
        }
    };
    let (identity, devices, inbox, motd, keep, announcements, (bot, bot_pending), blocked) =
        match loaded.await {
            Ok(found) => found,
            Err(e) => {
                tracing::error!("loading an account: {e:#}");
                drop_new_token().await;
                reject("server error".into());
                return None;
            }
        };

    let may_admin = scopes.split_whitespace().any(|s| s == "admin");
    // An app without admin rights sees the account as a plain one.
    account.role = account.role.filter(|_| may_admin);
    let conn = {
        let mut hub = state.hub.lock();
        // Counted under the same lock as the login, so logins at the same
        // moment cannot all slip under the limit.
        (hub.conns_of_id(account.id).len() < most).then(|| {
            hub.login(
                tx.clone(),
                hub::LoginInfo {
                    id: account.id,
                    name: account.username.clone(),
                    role: account.role,
                    may_admin,
                    device: device_token,
                    auth_generation: account.auth_generation,
                    first_party,
                },
            )
        })
    };
    let Some(conn) = conn else {
        drop_new_token().await;
        reject(too_many());
        return None;
    };

    // The account may have been disabled, its password changed, or the
    // token revoked, while this login was being checked: too early for
    // that to kick this connection, which was not in the hub yet. Now it
    // is, so a later change kicks it, and an earlier one shows here: the
    // account's auth generation has moved on since it was read with the
    // password or token. Nothing goes out to the connection, not even
    // Welcome with its new token, until this has passed.
    let still_valid = async {
        let current = state.db.account_by_id(account.id).await?;
        let active = current.is_some_and(|a| {
            !a.disabled
                && a.auth_generation == account.auth_generation
                && a.suspension(history::now()).is_none()
        });
        let token = match device_token {
            Some(id) => state.db.token_alive(id).await?,
            None => true,
        };
        anyhow::Ok(active && token)
    };
    let refused = match still_valid.await {
        Ok(true) => None,
        Ok(false) => Some(
            "You were logged out while logging in: the login was revoked, or the account disabled or suspended.",
        ),
        Err(e) => {
            tracing::error!("checking a login again: {e:#}");
            Some("server error")
        }
    };
    let domain = state.config.domain.clone();
    let device_list = match state.db.device_list(account.id).await {
        Ok(list) => list,
        Err(e) => {
            tracing::error!("reading a device list: {e:#}");
            None
        }
    };
    let mut welcome = vec![ServerMessage::Welcome {
        name: account.username.clone(),
        address: format!("{}@{domain}", account.username),
        domain,
        server: SERVER_NAME.into(),
        role: account.role,
        auto_join: state.settings().channels.auto_join,
        device_token: new_token.clone(),
        push_key: state.push.as_ref().map(|p| p.public_key().to_string()),
        identity,
        devices,
        device_list,
        motd,
        history: state.settings().history,
        keep,
        now: history::now(),
        server_name: state.settings().name,
        server_keys: match federation::keys::published(&state.db, history::now()).await {
            Ok(keys) => keys,
            Err(e) => {
                tracing::error!("reading the server's keys: {e:#}");
                Vec::new()
            }
        },
    }];
    let last_announcement = announcements
        .iter()
        .filter_map(|a| match a {
            ServerMessage::Announcement { id, .. } => Some(*id),
            _ => None,
        })
        .max();
    welcome.extend(announcements);
    if bot || bot_pending {
        welcome.push(ServerMessage::BotState {
            bot,
            pending: bot_pending,
        });
    }
    welcome.extend(restart::at_login(state));
    // An account that is local to this server is told so at each login;
    // one that is not hears of it only when that changes.
    let telling = state.local_telling.lock().await;
    let (local, local_locked) = state
        .db
        .local_account(account.id)
        .await
        .unwrap_or((true, false));
    if state.hub.lock().told_local(conn, local, local_locked) && local {
        welcome.push(ServerMessage::LocalAccount {
            on: true,
            locked: local_locked,
        });
    }
    drop(telling);
    // That the staff looked at a report it made, for the person's own
    // apps.
    let reviewed = if first_party {
        let (ids, told) = reports::at_login(state, account.id).await;
        welcome.extend(told);
        ids
    } else {
        Vec::new()
    };
    if first_party && let Ok(Some(notice)) = state.db.next_notice(account.id, None).await {
        welcome.push(notice);
    }
    if first_party && let Ok(offers) = state.db.offers(account.id).await {
        welcome.extend(offers);
    }
    // Warnings from the staff that wait for it, likewise.
    let warned = if first_party {
        let (ids, told) = actions::at_login(state, account.id).await;
        welcome.extend(told);
        ids
    } else {
        Vec::new()
    };
    if !inbox.is_empty() {
        welcome.push(ServerMessage::Inbox { items: inbox });
    }
    let (people, domains) = blocked;
    if !people.is_empty() || !domains.is_empty() {
        welcome.push(ServerMessage::Blocked { people, domains });
    }
    let welcomed = refused.is_none() && {
        let mut hub = state.hub.lock();
        if hub.link_waiting(account.id) {
            welcome.push(ServerMessage::LinkWaiting);
        }
        hub.welcome(conn, &welcome)
    };
    if !welcomed {
        state.hub.lock().disconnect(conn);
        drop_new_token().await;
        reject(
            refused
                .unwrap_or("The login ended while logging in. Try again.")
                .into(),
        );
        return None;
    }

    for id in &reviewed {
        if let Err(e) = state.db.report_told(id).await {
            tracing::error!("noting a reporter was told: {e:#}");
        }
    }
    for id in warned {
        if let Err(e) = state.db.warning_told(id).await {
            tracing::error!("noting a warning was given: {e:#}");
        }
    }

    // Noted only for the person's own apps: another app may not show it.
    if let Some(id) = last_announcement.filter(|_| first_party)
        && let Err(e) = state.db.set_seen_announcement(account.id, id).await
    {
        tracing::error!("noting announcements given: {e:#}");
    }

    // Only the person's own Hermod apps are devices: another app cannot
    // publish a certificate, so it has no use for a device id, and must not
    // claim (and then forget) another device's.
    let key_device = match key_device {
        Some(id) if first_party => match state
            .db
            .register_device(&id, account.id, device_token, take_over)
            .await
        {
            Ok(true) => Some(id),
            Ok(false) => {
                tracing::warn!(
                    user = crate::who!(&account.username),
                    "device id belongs to another account or device"
                );
                None
            }
            Err(e) => {
                tracing::error!("registering a device: {e:#}");
                None
            }
        },
        _ => None,
    };
    if let Some(role) = account.role {
        match admin::admin_state(state, role, &account.username).await {
            Ok(msg) => {
                let waiting = matches!(&msg, ServerMessage::AdminState { pending, .. } if !pending.is_empty());
                let mut hub = state.hub.lock();
                hub.send(conn, &msg);
                if waiting {
                    hub.send(
                        conn,
                        &ServerMessage::Notice {
                            message: "Sign-up requests are waiting for approval.".into(),
                        },
                    );
                }
            }
            Err(e) => tracing::error!("admin state: {e:#}"),
        }
    }
    Some(LoggedIn {
        fresh: password.then(|| db::deletion::Fresh::password(account.auth_generation)),
        conn,
        user_id: account.id,
        name: account.username,
        device_token,
        key_device,
        may_admin,
        first_party,
    })
}

/// The longest address a contact ticket's sender is kept under, in
/// bytes: the most a name and a domain come to, with room to spare.
const MAX_SENDER_ADDRESS: usize = 320;

/// Whether `from` can be the address of whoever sent a contact request:
/// a whole address, `name@domain`, no longer than an address is.
fn sender_address(from: &str) -> bool {
    let from = from.trim();
    let (name, domain) = hermod_proto::split_address(from);
    from.len() <= MAX_SENDER_ADDRESS
        && !name.is_empty()
        && domain.is_some_and(|d| hermod_proto::validate_domain(d).is_ok())
}

#[cfg(test)]
mod sender_address_tests {
    use super::sender_address;

    #[test]
    fn a_contact_tickets_sender_is_a_whole_address_of_an_addresss_length() {
        assert!(sender_address("ana@example.net"));
        assert!(sender_address(" Ana@Example.NET "));
        for bad in ["", "ana", "@example.net", "ana@", "ana@not a domain"] {
            assert!(!sender_address(bad), "{bad}");
        }
        let long = format!("{}@example.net", "a".repeat(400));
        assert!(!sender_address(&long));
    }
}

#[cfg(test)]
mod client_addr_tests {
    use super::*;
    use config::ProxyHeader;

    const PROXY: &str = "127.0.0.1:40000";

    fn addr(peer: &str, header: ProxyHeader, lines: &[&str], trusted: &[&str]) -> String {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(header.name(), line.parse().unwrap());
        }
        let trusted: Vec<ipnet::IpNet> = trusted
            .iter()
            .map(|t| config::parse_net(t).unwrap())
            .collect();
        client_addr(peer.parse().unwrap(), &headers, &trusted, header)
    }

    #[test]
    fn a_header_counts_only_from_a_trusted_proxy() {
        for header in [ProxyHeader::XRealIp, ProxyHeader::XForwardedFor] {
            assert_eq!(
                addr(PROXY, header, &["203.0.113.5"], &["127.0.0.1"]),
                "203.0.113.5"
            );
            // Straight from a client, the header is its own say-so.
            assert_eq!(
                addr(
                    "198.51.100.9:5000",
                    header,
                    &["203.0.113.5"],
                    &["127.0.0.1"]
                ),
                "198.51.100.9"
            );
            // A proxy not named is not believed.
            assert_eq!(addr(PROXY, header, &["203.0.113.5"], &[]), "127.0.0.1");
        }
        assert_eq!(
            addr(PROXY, ProxyHeader::XRealIp, &[], &["127.0.0.1"]),
            "127.0.0.1"
        );
    }

    #[test]
    fn only_the_header_chosen_is_read() {
        // nginx passes on a client's X-Forwarded-For as it came.
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "192.0.2.1".parse().unwrap());
        headers.insert("forwarded", "for=192.0.2.1".parse().unwrap());
        headers.insert("x-real-ip", "203.0.113.5".parse().unwrap());
        let trusted = [config::parse_net("127.0.0.1").unwrap()];
        assert_eq!(
            client_addr(
                PROXY.parse().unwrap(),
                &headers,
                &trusted,
                ProxyHeader::XRealIp
            ),
            "203.0.113.5"
        );
    }

    #[test]
    fn a_list_is_read_from_the_right_up_to_the_first_untrusted_hop() {
        let trusted = ["127.0.0.1", "10.0.0.0/8"];
        // The client made up 192.0.2.1; the first proxy heard 203.0.113.5.
        let xff = ProxyHeader::XForwardedFor;
        assert_eq!(
            addr(PROXY, xff, &["192.0.2.1, 203.0.113.5"], &trusted),
            "203.0.113.5"
        );
        // Through a second proxy of ours.
        assert_eq!(
            addr(PROXY, xff, &["192.0.2.1, 203.0.113.5, 10.1.2.3"], &trusted),
            "203.0.113.5"
        );
        // Split over header lines, the same.
        assert_eq!(
            addr(
                PROXY,
                xff,
                &["192.0.2.1, 203.0.113.5", "10.1.2.3"],
                &trusted
            ),
            "203.0.113.5"
        );
        // Every hop ours: the leftmost.
        assert_eq!(
            addr(PROXY, xff, &["10.9.9.9, 10.1.2.3"], &trusted),
            "10.9.9.9"
        );
        // A hop that is not an address stops the walk at the proxy that named it.
        assert_eq!(
            addr(PROXY, xff, &["192.0.2.1, nonsense, 10.1.2.3"], &trusted),
            "10.1.2.3"
        );
        assert_eq!(addr(PROXY, xff, &["nonsense"], &trusted), "127.0.0.1");
    }

    #[test]
    fn the_standard_forwarded_header_reads_the_same_way() {
        let fwd = ProxyHeader::Forwarded;
        let trusted = ["127.0.0.1", "::1"];
        assert_eq!(
            addr(
                PROXY,
                fwd,
                &[r#"for=192.0.2.1, for=203.0.113.5;proto=https"#],
                &trusted
            ),
            "203.0.113.5"
        );
        assert_eq!(
            addr(
                PROXY,
                fwd,
                &[r#"for="[2001:db8::7]:4711";by=127.0.0.1"#],
                &trusted
            ),
            "2001:db8::7"
        );
        // A hidden client: the proxy that hid it.
        assert_eq!(addr(PROXY, fwd, &["for=unknown"], &trusted), "127.0.0.1");
        assert_eq!(addr(PROXY, fwd, &["for=_hidden, for=::1"], &trusted), "::1");
    }
}
