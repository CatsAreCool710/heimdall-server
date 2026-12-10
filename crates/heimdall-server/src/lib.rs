//! Heimdall relay server.
//!
//! Accounts and what the server keeps for them live in SQLite ([`db`]).
//! Each device keeps one logged-in connection: [`hub`] has what belongs to
//! the account, [`rooms`] the conversations on it. The server knows who is
//! in which room while connected, but cannot open anything kept in a room,
//! and stores no contact lists or channel memberships. See
//! `docs/privacy.md`.

mod admin;
pub mod config;
pub mod db;
pub mod hub;
pub mod logging;
mod oauth;
mod push;
mod quic;
pub mod rooms;
mod web;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::get;
use db::{Account, AuthError, Db, TokenKind};
use futures_util::{SinkExt, StreamExt};
use heimdall_proto::{
    AudioDown, ClientMessage, FRAME_MS, MAX_VAULT, PROTOCOL_VERSION, RoomEvent, ServerMessage,
    address_key, split_address,
};
use hub::{ConnId, ECHO_DELAY, EchoPlayback, Hub, Outbound};
use rooms::Rooms;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// Name and version reported in `Welcome`.
pub const SERVER_NAME: &str = concat!("Heimdall ", env!("CARGO_PKG_VERSION"));

/// How many outgoing messages may queue up for one slow client before new
/// ones are dropped.
pub(crate) const CLIENT_QUEUE: usize = 512;

/// How long a new connection has to log in.
pub(crate) const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);

/// Extra wait after a failed login, to slow down password guessing.
pub(crate) const LOGIN_FAILURE_DELAY: Duration = Duration::from_secs(1);

/// How often the server pings each client. Keeps idle connections alive
/// through nginx, whose default `proxy_read_timeout` is 60 seconds.
const PING_INTERVAL: Duration = Duration::from_secs(25);

/// A client that sends nothing, not even a pong, for this long is gone.
const IDLE_LIMIT: Duration = Duration::from_secs(90);

/// Connections one account may have at once.
const MAX_CONNECTIONS: usize = 20;

/// Server settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// The domain this server is for, as in `kim@example.org`. Users and
    /// channels on this server are addressed with it, and other servers will
    /// find this one by it once federation lands.
    pub domain: String,
    /// Longest a single talk turn may last.
    pub max_talk: Duration,
    /// Where clients connect, as published in the discovery document, for
    /// when the server lives on another host than the domain, such as
    /// `wss://heimdall.example.org/ws` for `kim@example.org`. `None` means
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
            max_talk: Duration::from_secs(heimdall_proto::MAX_TALK_SECONDS),
            websocket_url: None,
            push_enabled: true,
            push_contact: None,
            push_allow_local: false,
            log_addresses: config::LogAddresses::Failures,
            quic: None,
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

    /// Turns a name or `name@domain` address typed by a user into a name on
    /// this server, or explains why it is not one.
    pub fn local_name(&self, raw: &str) -> Result<String, String> {
        match split_address(raw) {
            (_, Some(domain)) if !domain.eq_ignore_ascii_case(&self.domain) => Err(format!(
                "{} is on another server ({domain}). Talking across servers is not supported yet.",
                raw.trim()
            )),
            (name, _) => Ok(name.to_string()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct AppState {
    hub: Arc<Mutex<Hub>>,
    rooms: Arc<Mutex<Rooms>>,
    db: Db,
    config: Arc<Config>,
    limits: Arc<web::Limits>,
    push: Option<Arc<push::Push>>,
    /// Held while a channel's admin key or rules are read, checked and
    /// stored, so two admins' changes cannot both pass the version check.
    channel_writes: Arc<tokio::sync::Mutex<()>>,
    /// QUIC, once it is listening.
    quic: Arc<std::sync::OnceLock<quic::QuicInfo>>,
}

/// Runs the server on an already bound listener until the process stops.
pub async fn serve(listener: TcpListener, config: Config, db: Db) -> anyhow::Result<()> {
    let push = if config.push_enabled {
        Some(Arc::new(push::Push::load(&db, &config).await?))
    } else {
        None
    };
    let state = AppState {
        push,
        hub: Arc::new(Mutex::new(Hub::default())),
        rooms: Arc::new(Mutex::new(Rooms::default())),
        db,
        config: Arc::new(config),
        limits: Arc::new(web::Limits::default()),
        channel_writes: Arc::new(tokio::sync::Mutex::new(())),
        quic: Arc::default(),
    };
    if let Some(q) = state.config.quic.clone() {
        // Without QUIC, clients still get in over the WebSocket.
        match quic::start(state.clone(), &q).await {
            Ok(info) => {
                let _ = state.quic.set(info);
            }
            Err(e) => tracing::warn!("QUIC is off, clients will use the WebSocket: {e:#}"),
        }
    }

    let (sweeper_hub, sweeper_rooms) = (state.hub.clone(), state.rooms.clone());
    let max_talk = state.config.max_talk;
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tick.tick().await;
            sweeper_rooms.lock().unwrap().expire_talks(max_talk);
            let playbacks = sweeper_hub.lock().unwrap().expire(max_talk);
            playbacks.into_iter().for_each(spawn_echo);
        }
    });

    let sweeper_db = state.db.clone();
    let sweeper_limits = state.limits.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            sweeper_limits.tidy();
            if let Err(e) = sweeper_db.sweep_tokens().await {
                tracing::warn!("dropping expired tokens: {e:#}");
            }
            if let Err(e) = sweeper_db.sweep().await {
                tracing::warn!("dropping old room commits and notes: {e:#}");
            }
        }
    });

    let app = Router::new()
        .route("/ws", get(ws_handler))
        .route("/.well-known/heimdall", get(well_known))
        .merge(web::routes())
        .merge(oauth::routes())
        .with_state(state);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// Discovery document. Clients (and, later, other servers) fetch
/// `https://DOMAIN/.well-known/heimdall` to learn where the server for a
/// domain lives, so users only need to type their address.
async fn well_known(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let websocket = websocket_url(&state.config, &headers);
    axum::Json(serde_json::json!({
        "domain": state.config.domain,
        "websocket": websocket,
        "protocol": PROTOCOL_VERSION,
        "server": SERVER_NAME,
        "signups": state.db.signup_mode().await.unwrap_or_default(),
        "push_key": state.push.as_ref().map(|p| p.public_key().to_string()),
        "web": web_base(&state.config, &headers),
        "quic": state.quic.get().map(|q| serde_json::json!({
            "port": q.port,
            "host": state.config.quic.as_ref().and_then(|c| c.host.clone()),
            "cert_sha256": q.cert_sha256,
        })),
        "oauth": format!("{}/.well-known/oauth-authorization-server", web_base(&state.config, &headers)),
    }))
}

/// Where the web pages and the API are: the WebSocket's host, over HTTP(S).
pub(crate) fn web_base(config: &Config, headers: &HeaderMap) -> String {
    let ws = websocket_url(config, headers);
    let base = match ws.split_once("://") {
        Some(("ws", rest)) => format!("http://{rest}"),
        Some((_, rest)) => format!("https://{rest}"),
        None => ws.clone(),
    };
    match base
        .find('/')
        .and_then(|i| base[i + 2..].find('/').map(|j| i + 2 + j))
    {
        Some(path) => base[..path].to_string(),
        None => base,
    }
}

/// Where clients connect: `websocket_url` from the config, or else the
/// WebSocket on whatever host served this request.
pub(crate) fn websocket_url(config: &Config, headers: &HeaderMap) -> String {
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
        .await
        .is_err()
    {
        return;
    }
    let mut tick = tokio::time::interval(Duration::from_millis(FRAME_MS as u64));
    for (seq, payload) in frames {
        tick.tick().await;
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
                .encode(),
            ))
            .await
            .is_err()
        {
            return;
        }
    }
    let _ = tx
        .send(text(ServerMessage::EchoEnded {
            stream,
            reason: None,
        }))
        .await;
}

/// The client's address. Behind a reverse proxy on the same machine the TCP
/// peer is the proxy itself, so the address nginx passes in `X-Real-IP` is
/// used instead. The header is only trusted from a loopback peer.
fn client_addr(peer: SocketAddr, headers: &HeaderMap) -> String {
    if peer.ip().is_loopback()
        && let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
    {
        return real.to_string();
    }
    peer.ip().to_string()
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let addr = client_addr(peer, &headers);
    // Room for MLS GroupInfos of large channels; audio frames are small.
    ws.max_message_size(1024 * 1024)
        .on_upgrade(move |socket| handle_socket(state, socket, addr))
}

async fn handle_socket(state: AppState, socket: WebSocket, addr: String) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::channel::<Outbound>(CLIENT_QUEUE);

    let writer = tokio::spawn(async move {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.tick().await; // the first tick is immediate
        loop {
            let msg = tokio::select! {
                out = rx.recv() => match out {
                    Some(Outbound::Text(s)) => Message::Text(s.into()),
                    Some(Outbound::Binary(b)) => Message::Binary(b.into()),
                    Some(Outbound::Close) | None => break,
                },
                _ = ping.tick() => Message::Ping(Default::default()),
            };
            if sink.send(msg).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let (in_tx, inbound) = mpsc::channel::<Inbound>(CLIENT_QUEUE);
    tokio::spawn(async move {
        while let Some(Ok(msg)) = stream.next().await {
            let item = match msg {
                Message::Text(text) => Inbound::Text(text.to_string()),
                Message::Binary(bytes) => Inbound::Binary(bytes.to_vec()),
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => Inbound::Alive,
            };
            if in_tx.send(item).await.is_err() {
                break;
            }
        }
    });
    run_session(state, addr, inbound, tx, writer, Some(IDLE_LIMIT)).await
}

/// What came in on a connection, whatever carries it. The channel ends
/// when the connection does.
pub(crate) enum Inbound {
    Text(String),
    Binary(Vec<u8>),
    /// A ping or pong: the peer is still there.
    Alive,
}

/// One device's connection, from login to the end, over any transport:
/// what comes in arrives on `inbound`, what goes out is queued on `tx`
/// for the `writer` task. With `idle`, a connection silent that long is
/// dropped (QUIC has its own idle timeout).
pub(crate) async fn run_session(
    state: AppState,
    addr: String,
    mut inbound: mpsc::Receiver<Inbound>,
    tx: mpsc::Sender<Outbound>,
    mut writer: tokio::task::JoinHandle<()>,
    idle: Option<Duration>,
) {
    let first = match tokio::time::timeout(LOGIN_TIMEOUT, inbound.recv()).await {
        Ok(Some(Inbound::Text(text))) => ClientMessage::from_json(&text),
        Ok(_) => return finish(tx, writer).await,
        Err(_) => {
            let _ = tx.try_send(Outbound::Text(
                ServerMessage::Error {
                    message: "timed out waiting for login".into(),
                }
                .to_json(),
            ));
            return finish(tx, writer).await;
        }
    };
    let first = match first {
        Ok(msg) => msg,
        Err(e) => {
            let _ = tx.try_send(Outbound::Text(
                ServerMessage::Error {
                    message: e.to_string(),
                }
                .to_json(),
            ));
            return finish(tx, writer).await;
        }
    };

    let Some(LoggedIn {
        conn,
        user_id,
        name,
        device_token,
        key_device,
        may_admin,
    }) = login(&state, first, &tx, &addr).await
    else {
        return finish(tx, writer).await;
    };
    tracing::info!(conn, user = %name, addr = state.config.log_addr(&addr, false), "logged in");

    // Conversations happen on this same connection.
    let challenge = heimdall_proto::keys::random_challenge();
    let room_conn = {
        let mut rooms = state.rooms.lock().unwrap();
        let room_conn = rooms.connect(tx.clone(), address_key(&name, &state.config.domain));
        rooms.send(
            room_conn,
            &RoomEvent::Ready {
                challenge: challenge.to_vec(),
            },
        );
        room_conn
    };
    let mut budget = (rooms::MESSAGES_PER_MINUTE, Instant::now());
    let mut frames = (rooms::FRAMES_PER_SECOND, Instant::now());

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
        if !state.hub.lock().unwrap().is_online(conn) {
            break; // the account was disabled
        }
        if let Inbound::Text(_) = &msg {
            // Every message counts, not just room requests.
            if budget.1.elapsed() >= Duration::from_secs(60) {
                budget = (rooms::MESSAGES_PER_MINUTE, Instant::now());
            }
            if budget.0 == 0 {
                state.hub.lock().unwrap().send(
                    conn,
                    &ServerMessage::Error {
                        message: "slow down".into(),
                    },
                );
                continue;
            }
            budget.0 -= 1;
        }
        match msg {
            Inbound::Text(text) => match ClientMessage::from_json(&text) {
                Ok(ClientMessage::Room { request }) => {
                    rooms::handle(&state, room_conn, &challenge, request).await
                }
                Ok(msg) => {
                    let session = Session {
                        conn,
                        user_id,
                        name: &name,
                        device_token,
                        key_device: key_device.as_deref(),
                        may_admin,
                    };
                    handle_message(&state, &session, msg).await
                }
                Err(e) => state.hub.lock().unwrap().send(
                    conn,
                    &ServerMessage::Error {
                        message: e.to_string(),
                    },
                ),
            },
            Inbound::Binary(bytes) => {
                if frames.1.elapsed() >= Duration::from_secs(1) {
                    frames = (rooms::FRAMES_PER_SECOND, Instant::now());
                }
                // Faster than anyone talks: dropped.
                if frames.0 > 0 {
                    frames.0 -= 1;
                    if !state.hub.lock().unwrap().audio(conn, &bytes) {
                        state.rooms.lock().unwrap().audio(room_conn, &bytes);
                    }
                }
            }
            Inbound::Alive => {}
        }
    }

    state.rooms.lock().unwrap().disconnect(room_conn);
    state.hub.lock().unwrap().disconnect(conn);
    tracing::info!(conn, user = %name, "disconnected");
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

/// Closes a connection once what is queued for it is sent.
async fn finish(tx: mpsc::Sender<Outbound>, writer: tokio::task::JoinHandle<()>) {
    let _ = tx.send(Outbound::Close).await;
    drop(tx);
    let _ = writer.await;
}

/// Who a logged-in connection is.
#[derive(Clone, Copy)]
pub(crate) struct Session<'a> {
    pub(crate) conn: ConnId,
    pub(crate) user_id: i64,
    pub(crate) name: &'a str,
    pub(crate) device_token: Option<i64>,
    pub(crate) key_device: Option<&'a str>,
    /// Whether this login may use admin rights (an app's token may not).
    pub(crate) may_admin: bool,
}

async fn handle_message(state: &AppState, session: &Session<'_>, msg: ClientMessage) {
    if let Err(e) = handle_inner(state, session, msg).await {
        tracing::error!("account request: {e:#}");
        state.hub.lock().unwrap().send(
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
        conn,
        user_id,
        name,
        device_token,
        key_device,
        may_admin,
    } = *session;
    let db = &state.db;
    let send = |msg: ServerMessage| state.hub.lock().unwrap().send(conn, &msg);
    let error = |message: &str| ServerMessage::Error {
        message: message.to_string(),
    };
    match msg {
        // Handled by the connection loop, which keeps the room budget.
        ClientMessage::Room { .. } => {}
        ClientMessage::EchoStart => state.hub.lock().unwrap().echo_start(conn),
        ClientMessage::EchoEnd => {
            if let Some(playback) = state.hub.lock().unwrap().echo_end(conn, None) {
                spawn_echo(playback);
            }
        }
        ClientMessage::PushSubscribe {
            endpoint,
            p256dh,
            auth,
        } => send(push_subscribe(state, device_token, &endpoint, &p256dh, &auth).await),
        ClientMessage::PushUnsubscribe => {
            if let Some(id) = device_token {
                db.remove_push(id).await?;
            }
            send(ServerMessage::Notice {
                message: "Push notifications are off on this device.".into(),
            });
        }
        ClientMessage::SetIdentity { identity, replace } => {
            if !identity.verify() {
                return Ok(send(error("those keys do not check out")));
            }
            let old = db.identity(user_id).await?;
            if let Some(old) = &old
                && *old != identity
                && !replace
            {
                // Another device set the account up first.
                return Ok(send(ServerMessage::IdentityChanged {
                    identity: old.clone(),
                }));
            }
            let starting_over = old.is_some_and(|old| old != identity);
            db.set_identity(user_id, &identity).await?;
            if starting_over {
                tracing::info!(user = %name, "the account changed its keys");
                // The other devices no longer have the keys: their logins
                // go too, so a lost one cannot come back and start over.
                db.revoke_tokens_except(user_id, device_token).await?;
                state.hub.lock().unwrap().kick_others(
                    user_id,
                    conn,
                    "This account's keys were changed on another device. Log in again and link this device.",
                );
            } else {
                state.hub.lock().unwrap().send_account(
                    user_id,
                    Some(conn),
                    &ServerMessage::IdentityChanged { identity },
                );
            }
            send_devices(state, user_id).await?;
        }
        ClientMessage::SetDevice { cert } => {
            let Some(device) = key_device else {
                return Ok(send(error("log in with a device id first")));
            };
            let Some(identity) = db.identity(user_id).await? else {
                return Ok(send(error("publish the account's keys first")));
            };
            if cert.device != device
                || cert.address != address_key(name, &state.config.domain)
                || !cert.verify(&identity.identity_key)
            {
                return Ok(send(error(
                    "that certificate is not for this device, or not signed by this account",
                )));
            }
            db.set_device_cert(device, user_id, &cert).await?;
            send_devices(state, user_id).await?;
        }
        ClientMessage::RecoveryGet => {
            let data = db.recovery(user_id).await?;
            send(ServerMessage::Recovery { data });
        }
        ClientMessage::RecoveryPut { data } => {
            // 24 nonce bytes, 32 secret bytes and a 16-byte tag.
            if data.len() > 128 {
                return Ok(send(error("that recovery copy is too large")));
            }
            db.set_recovery(user_id, &data).await?;
        }
        ClientMessage::VaultGet => {
            let (version, data) = db.vault(user_id).await?;
            send(ServerMessage::Vault { version, data });
        }
        ClientMessage::VaultPut { version, data } => {
            if data.len() > MAX_VAULT {
                return Ok(send(error("the vault is too large")));
            }
            match db.put_vault(user_id, version, &data).await? {
                Ok(version) => {
                    send(ServerMessage::VaultSaved { version });
                    state.hub.lock().unwrap().send_account(
                        user_id,
                        Some(conn),
                        &ServerMessage::VaultChanged { version },
                    );
                }
                Err((version, data)) => send(ServerMessage::VaultConflict { version, data }),
            }
        }
        ClientMessage::InboxAck { id } => db.ack_inbox(user_id, id).await?,
        ClientMessage::LinkStart { message } => {
            if message.len() > 256 {
                return Ok(send(error("that linking message is too large")));
            }
            state.hub.lock().unwrap().link_start(conn, message);
        }
        ClientMessage::LinkFetch => {
            // The hub's lock must be let go before replying.
            let waiting = state.hub.lock().unwrap().link_fetch(conn);
            match waiting {
                Some(message) => send(ServerMessage::LinkPending { message }),
                None => send(error(
                    "no new device is waiting to be linked; log in on it first",
                )),
            }
        }
        ClientMessage::LinkAnswer { message, sealed } => {
            if message.len() > 256 || sealed.len() > 256 {
                return Ok(send(error("that linking answer is too large")));
            }
            if !state.hub.lock().unwrap().link_answer(conn, message, sealed) {
                send(error(
                    "the new device is no longer waiting; start again on it",
                ));
            }
        }
        ClientMessage::Admin(_) if !may_admin => send(error(
            "this app was not given admin rights when you approved it",
        )),
        ClientMessage::Admin(request) => match admin::apply(state, user_id, request).await {
            Ok(Some(message)) => {
                send(ServerMessage::Notice { message });
                // Every admin online, this one included, gets the new state.
                admin::broadcast_state(state).await;
            }
            Ok(None) => send(admin::admin_state(state).await?),
            Err(message) => send(error(&message)),
        },
        ClientMessage::ForgetDevice => {
            if let Some(id) = key_device {
                db.forget_device(id, user_id).await?;
                send_devices(state, user_id).await?;
            }
            match device_token {
                Some(id) => {
                    db.revoke_token(id).await?;
                    state.hub.lock().unwrap().kick_device(
                        user_id,
                        id,
                        "This device is logged out.",
                    );
                }
                None => send(ServerMessage::Notice {
                    message: "This device is logged out.".into(),
                }),
            }
        }
        ClientMessage::Login { .. } | ClientMessage::TokenLogin { .. } => {
            send(error("already logged in"))
        }
    }
    Ok(())
}

/// Tells all of an account's devices what its devices are now.
async fn send_devices(state: &AppState, user_id: i64) -> anyhow::Result<()> {
    let devices = state.db.device_certs(user_id).await?;
    state
        .hub
        .lock()
        .unwrap()
        .send_account(user_id, None, &ServerMessage::Devices { devices });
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
) -> ServerMessage {
    let error = |message: &str| ServerMessage::Error {
        message: message.to_string(),
    };
    let Some(push) = &state.push else {
        return error("this server does not send push notifications");
    };
    let Some(token_id) = device_token else {
        return error("stay logged in on this device to get push notifications");
    };
    let (p256dh, auth) = match push.check(endpoint, p256dh, auth) {
        Ok(keys) => keys,
        Err(problem) => return error(&problem),
    };
    match state.db.set_push(token_id, endpoint, &p256dh, &auth).await {
        Ok(()) => ServerMessage::Notice {
            message: "Push notifications are on for this device.".into(),
        },
        Err(e) => {
            tracing::error!("storing a push subscription: {e:#}");
            error("server error")
        }
    }
}

struct LoggedIn {
    conn: ConnId,
    user_id: i64,
    name: String,
    /// The device token this connection logged in with or was given.
    device_token: Option<i64>,
    /// The app install's device id, once registered.
    key_device: Option<String>,
    may_admin: bool,
}

/// Checks `Login` or `TokenLogin`. Returns the session, or `None` after
/// sending the client an error.
async fn login(
    state: &AppState,
    first: ClientMessage,
    tx: &mpsc::Sender<Outbound>,
    addr: &str,
) -> Option<LoggedIn> {
    let reject = |message: String| {
        let _ = tx.try_send(Outbound::Text(ServerMessage::Error { message }.to_json()));
    };
    let (protocol, key_device) = match &first {
        ClientMessage::Login {
            protocol,
            key_device,
            ..
        }
        | ClientMessage::TokenLogin {
            protocol,
            key_device,
            ..
        } => (*protocol, key_device.clone()),
        _ => {
            reject("log in first".into());
            return None;
        }
    };
    if let Some(id) = &key_device
        && !heimdall_proto::valid_key_device(id)
    {
        reject("that device id is not valid".into());
        return None;
    }
    if protocol != PROTOCOL_VERSION {
        reject(format!(
            "this server speaks protocol version {PROTOCOL_VERSION}, the client speaks {protocol}; update the client"
        ));
        return None;
    }

    // Check who it is: (account, device label to issue a token for, device
    // token already in use).
    // What the login may do: a password login everything, a token what it
    // was given.
    let mut scopes = db::ALL_SCOPES.to_string();
    let (mut account, device, mut device_token): (Account, Option<String>, Option<i64>) =
        match first {
            ClientMessage::Login {
                username,
                password,
                device,
                ..
            } => {
                let username = match state.config.local_name(&username) {
                    Ok(name) => name,
                    Err(e) => {
                        reject(e);
                        return None;
                    }
                };
                // The same limit as the web login form, per address.
                if !state.limits.allow(addr) {
                    tracing::warn!(addr = state.config.log_addr(addr, true), "too many logins");
                    tokio::time::sleep(LOGIN_FAILURE_DELAY).await;
                    reject("too many attempts; wait a minute and try again".into());
                    return None;
                }
                match state.db.verify(&username, &password).await {
                    Ok(account) => (account, device, None),
                    Err(e) => {
                        if let AuthError::Internal(inner) = &e {
                            tracing::error!("login error: {inner:#}");
                        }
                        if matches!(e, AuthError::BadCredentials) {
                            tracing::warn!(addr = state.config.log_addr(addr, true), user = %username.trim(), "failed login");
                            tokio::time::sleep(LOGIN_FAILURE_DELAY).await;
                        }
                        reject(e.to_string());
                        return None;
                    }
                }
            }
            ClientMessage::TokenLogin { token, device, .. } => {
                let found = match state.db.use_token(&token, TokenKind::Device).await {
                    Ok(Some(found)) => Some((found, None, true)),
                    Ok(None) => match state.db.use_token(&token, TokenKind::Link).await {
                        Ok(found) => found.map(|f| (f, device, false)),
                        Err(e) => {
                            tracing::error!("token login: {e:#}");
                            None
                        }
                    },
                    Err(e) => {
                        tracing::error!("token login: {e:#}");
                        None
                    }
                };
                match found {
                    Some((found, _, _)) if !found.allows("talk") => {
                        reject("this app was not given the right to talk; approve it again with talk ticked".into());
                        return None;
                    }
                    Some((found, device, is_device)) => {
                        scopes = found.scopes.clone();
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
                }
                new_token = Some(token);
            }
            Err(e) => tracing::error!("issuing a device token: {e:#}"),
        }
    }

    let key_device = match key_device {
        Some(id) => match state
            .db
            .register_device(&id, account.id, device_token)
            .await
        {
            Ok(true) => Some(id),
            Ok(false) => {
                tracing::warn!(user = %account.username, "device id belongs to another account");
                None
            }
            Err(e) => {
                tracing::error!("registering a device: {e:#}");
                None
            }
        },
        None => None,
    };

    let loaded = async {
        anyhow::Ok((
            state.db.identity(account.id).await?,
            state.db.device_certs(account.id).await?,
            state.db.inbox(account.id).await?,
        ))
    };
    let (identity, devices, inbox) = match loaded.await {
        Ok(found) => found,
        Err(e) => {
            tracing::error!("loading an account: {e:#}");
            reject("server error".into());
            return None;
        }
    };

    let full = state.hub.lock().unwrap().conns_of_id(account.id).len() >= MAX_CONNECTIONS;
    if full {
        reject(format!(
            "this account already has {MAX_CONNECTIONS} connections; close some first"
        ));
        return None;
    }
    let may_admin = scopes.split_whitespace().any(|s| s == "admin");
    // An app without admin rights sees the account as a plain one.
    account.admin &= may_admin;
    let conn = {
        let mut hub = state.hub.lock().unwrap();
        let conn = hub.login(
            tx.clone(),
            account.id,
            account.username.clone(),
            account.admin,
            device_token,
        );
        let domain = state.config.domain.clone();
        hub.send(
            conn,
            &ServerMessage::Welcome {
                name: account.username.clone(),
                address: format!("{}@{domain}", account.username),
                domain,
                server: SERVER_NAME.into(),
                admin: account.admin,
                device_token: new_token,
                push_key: state.push.as_ref().map(|p| p.public_key().to_string()),
                identity,
                devices,
            },
        );
        if !inbox.is_empty() {
            hub.send(conn, &ServerMessage::Inbox { items: inbox });
        }
        if hub.link_waiting(account.id) {
            hub.send(conn, &ServerMessage::LinkWaiting);
        }
        conn
    };
    if account.admin {
        match admin::admin_state(state).await {
            Ok(msg) => {
                let waiting = matches!(&msg, ServerMessage::AdminState { pending, .. } if !pending.is_empty());
                let hub = state.hub.lock().unwrap();
                hub.send(conn, &msg);
                if waiting {
                    hub.send(
                        conn,
                        &ServerMessage::Notice {
                            message: "Sign-ups are waiting for approval.".into(),
                        },
                    );
                }
            }
            Err(e) => tracing::error!("admin state: {e:#}"),
        }
    }
    Some(LoggedIn {
        conn,
        user_id: account.id,
        name: account.username,
        device_token,
        key_device,
        may_admin,
    })
}
