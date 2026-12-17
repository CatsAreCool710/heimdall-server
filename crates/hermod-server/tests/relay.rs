//! Starts a real server on a free port, with an in-memory database, and
//! drives it with WebSocket clients, logged in as the apps are.

#[path = "common/owner.rs"]
mod owner;

use std::collections::VecDeque;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hermod_e2ee::{AccountSecret, Link, RoomKey};
use hermod_proto::due::{ActionKind, Due, SignedChannelAction};
use hermod_proto::{
    AdminRequest, AudioDown, AudioUp, ClientMessage, PROTOCOL_VERSION, PushEvent, RoomCommit,
    RoomEvent, RoomRequest, ServerMessage, ServerRole, SettingsChange, SignupMode,
};
use hermod_server::db::{Db, NewAccount, TokenKind};
use hermod_server::{Config, serve_with};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

/// A connection, keeping what arrived while the test waited for something
/// else: account messages, room events and audio come on the one socket.
struct Ws {
    inner: WebSocketStream<MaybeTlsStream<TcpStream>>,
    account: VecDeque<ServerMessage>,
    room: VecDeque<RoomEvent>,
    /// The changes to rooms' groups it was told are due, apart from the
    /// other room events: they come whenever a room's rules or members
    /// change, and only the tests of dues read them.
    dues: VecDeque<RoomEvent>,
    audio: VecDeque<Vec<u8>>,
    /// The challenge from `Ready`, sent right after login.
    challenge: Option<Vec<u8>>,
    /// What the server last said of the account's other connections,
    /// apart from the account messages: it comes whenever a device of
    /// the account comes or goes, and only the tests of read notes read
    /// it.
    others: Option<bool>,
}

impl Ws {
    async fn connect(url: &str) -> Ws {
        let (inner, _) = connect_async(url).await.unwrap();
        Ws {
            inner,
            account: VecDeque::new(),
            room: VecDeque::new(),
            dues: VecDeque::new(),
            audio: VecDeque::new(),
            challenge: None,
            others: None,
        }
    }

    /// Reads one more message off the socket into the queues.
    async fn pull(&mut self, wait: Duration) -> bool {
        loop {
            let msg = match tokio::time::timeout(wait, self.inner.next()).await {
                Err(_) => return false,
                Ok(msg) => msg.expect("connection closed").unwrap(),
            };
            match msg {
                Message::Text(t) => match ServerMessage::from_json(t.as_str()).unwrap() {
                    ServerMessage::Room {
                        event: RoomEvent::Ready { challenge },
                    } => self.challenge = Some(challenge),
                    ServerMessage::Room {
                        event: event @ RoomEvent::Due { .. },
                    } => self.dues.push_back(event),
                    ServerMessage::Room { event } => self.room.push_back(event),
                    ServerMessage::AccountConnections { others } => self.others = Some(others),
                    other => self.account.push_back(other),
                },
                Message::Binary(b) => self.audio.push_back(b.to_vec()),
                Message::Ping(_) | Message::Pong(_) => continue,
                other => panic!("unexpected {other:?}"),
            }
            return true;
        }
    }
}

const PASSWORD: &str = "test password";

struct Server {
    url: String,
    db: Db,
}

fn operator() -> hermod_server::db::RestrictionBy<'static> {
    static CONFIG: std::sync::LazyLock<Config> = std::sync::LazyLock::new(|| Config {
        domain: "example.org".into(),
        ..Default::default()
    });
    hermod_server::db::RestrictionBy::operator(&CONFIG)
}

/// Starts a server for `example.org` with accounts Kim, Sam and Ana.
/// A channel admin in these tests: an account's identity key, the one
/// admin on the channel's first roster.
#[derive(Clone)]
struct ChannelAdmin(AccountSecret);

impl ChannelAdmin {
    fn generate() -> ChannelAdmin {
        ChannelAdmin(AccountSecret::generate())
    }

    async fn publish(&self, db: &Db, id: i64) {
        assert!(
            db.replace_identity(id, None, &self.0.identity_info(), None, None, 0, &[])
                .await
                .unwrap()
        );
    }

    async fn named(db: &Db, name: &str) -> Self {
        let key = Self::generate();
        key.publish(db, db.find_user(name).await.unwrap().unwrap().id)
            .await;
        key
    }

    // Keep the signing Owner independent of the account exercising a
    // member path, for example creating an unsigned member ticket.
    async fn local(db: &Db) -> Self {
        let key = Self::generate();
        let id = db
            .create_user(key.admin().address.split('@').next().unwrap(), PASSWORD)
            .await
            .unwrap()
            .id;
        key.publish(db, id).await;
        key
    }

    /// The identity key the admin signs with.
    fn public(&self) -> Vec<u8> {
        self.0.identity_key()
    }

    fn admin(&self) -> hermod_proto::moderation::Admin {
        hermod_proto::moderation::Admin {
            address: format!(
                "casey{:x}@example.org",
                u32::from_be_bytes(self.public()[..4].try_into().unwrap())
            ),
            key: self.public(),
            level: hermod_proto::moderation::Level::Owner,
        }
    }

    /// The first roster of a channel made in `room`, naming this admin.
    fn first(&self, room: &str) -> hermod_proto::moderation::SignedRoster {
        let roster = hermod_proto::moderation::NextRoster::first(room).roster(vec![self.admin()]);
        self.0.sign_roster(&roster)
    }

    fn sign_action(&self, challenge: &[u8], room: &str, action: &str) -> Vec<u8> {
        self.0.sign_admin_action(challenge, room, action)
    }

    /// Signs an action of `kind` on `who` in `room`, now.
    fn act(&self, room: &str, who: &str, kind: ActionKind) -> SignedChannelAction {
        self.act_at(room, who, kind, hermod_server::history::now() as u64)
    }

    /// Signs an action of `kind` on `who` in `room`, at `at`. These
    /// servers keep no encrypted group: any group id does.
    fn act_at(&self, room: &str, who: &str, kind: ActionKind, at: u64) -> SignedChannelAction {
        self.0
            .sign_channel_action(room, (b"the group", 0), who, kind, at)
    }

    /// Signs a kick of `who` from `room`, now.
    fn kick(&self, room: &str, who: &str) -> SignedChannelAction {
        self.act(room, who, ActionKind::Kick)
    }

    fn sign_move(&self, from: &str, to: &str, version: u64) -> Vec<u8> {
        self.0.sign_move(from, to, version)
    }

    /// Signs rules under the channel's first roster. The servers in
    /// these tests talk to no other, so every channel lives on its
    /// server only and its rules say so.
    fn sign_policy(
        &self,
        policy: &hermod_proto::moderation::Policy,
    ) -> hermod_proto::moderation::SignedPolicy {
        self.sign_policy_under(policy, 1)
    }

    fn sign_policy_under(
        &self,
        policy: &hermod_proto::moderation::Policy,
        roster: u64,
    ) -> hermod_proto::moderation::SignedPolicy {
        let mut policy = policy.clone();
        policy.roster = roster;
        policy.local_to.get_or_insert_with(|| "example.org".into());
        self.0.sign_policy(&policy)
    }
}

/// The identity keys of a channel's admins, from its newest roster.
/// A note for an inbox, padded to the size every inbox note is.
fn inbox_note(what: &[u8]) -> Vec<u8> {
    let mut note = what.to_vec();
    note.resize(hermod_proto::MAX_NOTE, 0);
    note
}

fn admins_of(state: &hermod_proto::moderation::ChannelState) -> Vec<Vec<u8>> {
    let admins = state
        .admins(None)
        .expect("a chain of rosters that checks out");
    admins.roster.admins.into_iter().map(|a| a.key).collect()
}

/// The room of public channel `name` on the test server.
fn channel_room(name: &str) -> String {
    RoomKey::for_channel(name, "example.org", hermod_proto::Reach::Local).id()
}

/// A server whose owners opened public channels to everyone, unless
/// `config` has channel rules of its own: most tests make channels as
/// ordinary accounts. [`start_as_shipped`] is one as it starts.
async fn start_with(mut config: Config) -> Server {
    if config.channels == hermod_proto::ChannelRules::default() {
        config.channels.public = hermod_proto::ChannelMakers::Everyone;
    }
    start_as_shipped(config).await
}

async fn start_as_shipped(config: Config) -> Server {
    let db = Db::open_in_memory().await.unwrap();
    for name in ["Kim", "Sam", "Ana"] {
        db.create_user(name, PASSWORD).await.unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ws", listener.local_addr().unwrap());
    tokio::spawn(serve_with(listener, config, db.clone(), None));
    Server { url, db }
}

async fn start() -> Server {
    start_with(Config {
        domain: "example.org".into(),
        ..Config::default()
    })
    .await
}

async fn send(ws: &mut Ws, msg: ClientMessage) {
    ws.inner
        .send(Message::Text(msg.to_json().into()))
        .await
        .unwrap();
}

async fn send_room(ws: &mut Ws, request: RoomRequest) {
    if let Some(tree) = tree_before(&request) {
        send(ws, ClientMessage::Room { request: tree }).await;
    }
    send(
        ws,
        ClientMessage::Room {
            request: member_signed(request),
        },
    )
    .await;
}

/// As [`send_room`], with the request as it is: a `create_ticket`
/// that nobody signed stays unsigned, and a `create` or `commit` goes
/// with no tree before it.
async fn send_room_as_is(ws: &mut Ws, request: RoomRequest) {
    send(ws, ClientMessage::Room { request }).await;
}

/// The ratchet tree a device sends just before a `create` or `commit`
/// for the epoch it makes ([`RoomRequest::Tree`]): one part, of bytes
/// the server keeps as they come.
fn tree_before(request: &RoomRequest) -> Option<RoomRequest> {
    let (room, epoch) = match request {
        RoomRequest::Create { room, .. } => (room, 0),
        RoomRequest::Commit { room, epoch, .. } => (room, epoch + 1),
        _ => return None,
    };
    Some(RoomRequest::Tree {
        room: room.clone(),
        epoch,
        data: format!("tree {epoch}").into_bytes(),
        more: false,
    })
}

/// `request` as a member's device sends it: a `create_ticket` that the
/// test did not sign gets the time and a signature, as every device
/// gives one. The server keeps a member's signature as it comes, since
/// the key that counts is in the encrypted group, and these tests have
/// no devices that check it: the key here is nobody's.
fn member_signed(request: RoomRequest) -> RoomRequest {
    match request {
        RoomRequest::CreateTicket {
            room,
            hash,
            key,
            label,
            expires_in,
            uses,
            guest,
            listener,
            made: 0,
            signature,
        } if signature.is_empty() => {
            let terms = hermod_proto::TicketTerms {
                label: label.clone(),
                expires_in,
                uses,
                guest,
                listener,
            };
            let made = u64::try_from(hermod_server::history::now()).unwrap();
            let record = AccountSecret::generate().sign_ticket(
                &room,
                "member@example.org",
                (&hash, &key),
                &terms,
                made,
            );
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
                signature: record.signature,
            }
        }
        other => other,
    }
}

/// How long a test waits for what the server sends. Long enough for a
/// busy machine, as on a CI runner or with other tests and builds
/// running: a wait ends as soon as the message comes, so only a test
/// that fails waits it out.
const WAIT: Duration = Duration::from_secs(10);

/// The next account message. Fails the test after [`WAIT`].
async fn recv(ws: &mut Ws) -> ServerMessage {
    loop {
        if let Some(msg) = ws.account.pop_front() {
            return msg;
        }
        assert!(ws.pull(WAIT).await, "timed out waiting for a message");
    }
}

/// The next account message that is not a notice or a device list.
async fn recv_event(ws: &mut Ws) -> ServerMessage {
    loop {
        match recv(ws).await {
            ServerMessage::Notice { .. } | ServerMessage::Devices { .. } => continue,
            other => return other,
        }
    }
}

/// The challenge that opens rooms on this connection.
async fn challenge(ws: &mut Ws) -> Vec<u8> {
    loop {
        if let Some(challenge) = ws.challenge.clone() {
            return challenge;
        }
        assert!(ws.pull(WAIT).await, "timed out waiting for ready");
    }
}

/// The next room event.
async fn recv_room(ws: &mut Ws) -> RoomEvent {
    loop {
        if let Some(event) = ws.room.pop_front() {
            return event;
        }
        assert!(ws.pull(WAIT).await, "timed out waiting for a room event");
    }
}

async fn recv_audio(ws: &mut Ws) -> AudioDown {
    loop {
        if let Some(frame) = ws.audio.pop_front() {
            return AudioDown::decode(&frame).unwrap();
        }
        assert!(ws.pull(WAIT).await, "timed out waiting for audio");
    }
}

/// Asserts no room event or audio arrives for a short while.
async fn quiet(ws: &mut Ws) {
    while ws.pull(Duration::from_millis(250)).await {}
    assert!(ws.room.is_empty(), "expected silence, got {:?}", ws.room);
    assert!(ws.audio.is_empty(), "expected silence, got audio");
}

/// What a test sends first on a connection: a message, or a password
/// login or sign-up made with OPAQUE, as the apps make them.
enum Hello {
    Message(ClientMessage),
    Login {
        username: String,
        password: String,
        protocol: u32,
        device: Option<String>,
        key_device: Option<String>,
    },
    Signup {
        username: String,
        password: String,
        invite: Option<String>,
    },
}

impl From<ClientMessage> for Hello {
    fn from(msg: ClientMessage) -> Self {
        Hello::Message(msg)
    }
}

fn password_login(name: &str, device: Option<&str>, key_device: Option<&str>) -> Hello {
    Hello::Login {
        username: name.into(),
        password: PASSWORD.into(),
        protocol: PROTOCOL_VERSION,
        device: device.map(Into::into),
        key_device: key_device.map(Into::into),
    }
}

/// Sends what a client sends first, and carries out the OPAQUE steps of a
/// password login or sign-up: the reply after them (a welcome or an error).
async fn hello_on(ws: &mut Ws, hello: Hello) -> ServerMessage {
    match hello {
        Hello::Message(msg) => {
            send(ws, msg).await;
            recv(ws).await
        }
        Hello::Login {
            username,
            password,
            protocol,
            device,
            key_device,
        } => {
            let (client, request) = hermod_opaque::login_start(&password).unwrap();
            let start = ClientMessage::LoginStart {
                username,
                request,
                protocol,
                device,
                key_device,
            };
            send(ws, start).await;
            let response = match recv(ws).await {
                ServerMessage::LoginChallenge { response } => response,
                other => return other,
            };
            // A wrong password shows here, on the client. The test sends
            // something anyway, as a broken client might, to hear the
            // server refuse it.
            let finalization = client
                .finish(&password, &response)
                .unwrap_or_else(|_| vec![0; 64]);
            send(ws, ClientMessage::LoginFinish { finalization }).await;
            recv(ws).await
        }
        Hello::Signup {
            username,
            password,
            invite,
        } => {
            let (client, request) = hermod_opaque::register_start(&password).unwrap();
            let start = ClientMessage::SignupStart {
                username,
                request,
                protocol: PROTOCOL_VERSION,
                invite,
                note: "a friend of Kim".into(),
                device: Some("Phone".into()),
                key_device: Some("new-device-1".into()),
            };
            send(ws, start).await;
            let response = match recv(ws).await {
                ServerMessage::SignupChallenge { response } => response,
                other => return other,
            };
            let record = client.finish(&password, &response).unwrap();
            send(ws, ClientMessage::SignupFinish { record }).await;
            recv(ws).await
        }
    }
}

/// Sends the first message on a new connection and returns the reply.
async fn first_reply(url: &str, hello: impl Into<Hello>) -> (Ws, ServerMessage) {
    let mut ws = Ws::connect(url).await;
    let reply = hello_on(&mut ws, hello.into()).await;
    (ws, reply)
}

/// Logs in as an app install with device id `device`, returning the socket
/// and the welcome.
async fn login_as(url: &str, name: &str, device: &str) -> (Ws, ServerMessage) {
    let (ws, welcome) = first_reply(url, password_login(name, None, Some(device))).await;
    assert!(
        matches!(welcome, ServerMessage::Welcome { .. }),
        "expected welcome, got {welcome:?}"
    );
    (ws, welcome)
}

async fn login(url: &str, name: &str) -> Ws {
    let device = format!("{}-device", name.split('@').next().unwrap().to_lowercase());
    login_as(url, name, &device).await.0
}

/// Logs in as `name`, as the app does, ready to open rooms.
async fn connect(url: &str, name: &str) -> Person {
    let (mut ws, _) = login_as(url, name, &format!("{}-device", name.to_lowercase())).await;
    let challenge = challenge(&mut ws).await;
    Person {
        ws,
        challenge,
        name: name.to_string(),
        secret: None,
    }
}

struct Person {
    ws: Ws,
    challenge: Vec<u8>,
    /// The account's name, as it logged in.
    name: String,
    /// The account's secret, once it published an identity key
    /// ([`with_identity`]).
    secret: Option<AccountSecret>,
}

impl Person {
    fn open_request(&self, key: &RoomKey, watch: Option<&str>) -> RoomRequest {
        RoomRequest::Open {
            hub: None,
            at: None,
            room: key.id(),
            auth_key: key.auth_key(),
            proof: key.prove(&self.challenge),
            watch: watch.map(Into::into),
            accept: self.accept(key, &test_ticket(key), 0, false),
            keep: None,
        }
    }

    /// The account's address on the test server.
    fn address(&self) -> String {
        format!("{}@example.org", self.name.to_lowercase())
    }

    /// What this account's device signs to join the room of `key` with
    /// `ticket`, a guest pass of `seconds` if that is not 0, and
    /// listen-only if `listener`. None before the account has an
    /// identity key.
    fn accept(
        &self,
        key: &RoomKey,
        ticket: &hermod_proto::JoinTicket,
        seconds: u32,
        listener: bool,
    ) -> Option<hermod_proto::JoinAccept> {
        let at = u64::try_from(hermod_server::history::now()).unwrap();
        self.secret.as_ref().map(|secret| {
            secret.sign_join_accept(&key.id(), &self.address(), ticket, seconds, listener, at)
        })
    }

    /// Opens a room and returns this connection's number in it. An
    /// invite-only channel takes a new member only with the account's
    /// signature for the ticket, so an account that is turned away for
    /// having none publishes an identity key and signs, as an app does
    /// before it joins.
    async fn open(&mut self, key: &RoomKey) -> u32 {
        let open = self.open_request(key, None);
        send_room(&mut self.ws, open).await;
        let mut event = recv_room(&mut self.ws).await;
        if self.secret.is_none()
            && matches!(
                event,
                RoomEvent::TicketRefused {
                    why: hermod_proto::TicketRefusal::Needed,
                    ..
                }
            )
        {
            with_identity(self).await;
            let open = self.open_request(key, None);
            send_room(&mut self.ws, open).await;
            event = recv_room(&mut self.ws).await;
        }
        match event {
            RoomEvent::Opened { room, sub, .. } if room == key.id() => sub,
            other => panic!("expected opened, got {other:?}"),
        }
    }

    async fn talk_start(&mut self, key: &RoomKey, note: &[u8]) -> u32 {
        self.talk_at(key, note, hermod_proto::moderation::VoiceQuality::High)
            .await
    }

    /// Takes the floor, saying the talk goes at `quality`.
    async fn talk_at(
        &mut self,
        key: &RoomKey,
        note: &[u8],
        quality: hermod_proto::moderation::VoiceQuality,
    ) -> u32 {
        self.ask_to_talk(key, note, quality).await;
        match recv_room(&mut self.ws).await {
            RoomEvent::TalkGranted { stream, .. } => stream,
            other => panic!("expected a grant, got {other:?}"),
        }
    }

    /// Asks for the floor, saying the talk goes at `quality`.
    async fn ask_to_talk(
        &mut self,
        key: &RoomKey,
        note: &[u8],
        quality: hermod_proto::moderation::VoiceQuality,
    ) {
        send_room(
            &mut self.ws,
            RoomRequest::TalkStart {
                room: key.id(),
                note: note.to_vec(),
                quality,
                admin: None,
                owner: None,
            },
        )
        .await;
    }
}

async fn send_frames(ws: &mut Ws, frames: u32, fill: u8) {
    for seq in 0..frames {
        ws.inner
            .send(Message::Binary(
                AudioUp {
                    seq,
                    payload: vec![fill; 20],
                }
                .encode()
                .into(),
            ))
            .await
            .unwrap();
    }
}

/// Sends `packets` packets of sealed sound, each of `bytes` bytes.
async fn send_sound(ws: &mut Ws, packets: u32, bytes: usize) {
    for seq in 0..packets {
        let frame = AudioUp {
            seq,
            payload: vec![7; bytes],
        };
        ws.inner
            .send(Message::Binary(frame.encode().into()))
            .await
            .unwrap();
    }
}

/// Waits for a message `pick` takes on an account connection.
async fn wait_for<T>(ws: &mut Ws, mut pick: impl FnMut(ServerMessage) -> Option<T>) -> T {
    loop {
        let msg = recv(ws).await;
        if let ServerMessage::Error { message } = &msg {
            panic!("unexpected error: {message}");
        }
        if let Some(found) = pick(msg) {
            return found;
        }
    }
}

// --- logging in ---------------------------------------------------------

/// Waits for the server to end a connection, with the error it gives.
async fn ended(ws: &mut Ws) -> String {
    let mut error = None;
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.inner.next().await {
                Some(Ok(Message::Text(t))) => {
                    if let Ok(ServerMessage::Error { message }) =
                        ServerMessage::from_json(t.as_str())
                    {
                        error = Some(message);
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the connection stayed open");
    error.expect("told why")
}

/// A server behind nginx on this machine, which passes each client's
/// address in X-Real-IP.
async fn start_behind_proxy() -> Server {
    start_with(Config {
        domain: "example.org".into(),
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        ..Config::default()
    })
    .await
}

/// A password login's first step for `name` from `addr` (through the
/// proxy): its answer, or the error.
async fn login_from(server: &Server, addr: &str, name: &str, password: &str) -> String {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = server.url.clone().into_client_request().unwrap();
    request
        .headers_mut()
        .insert("x-real-ip", addr.parse().unwrap());
    let (inner, _) = connect_async(request).await.unwrap();
    let mut ws = Ws {
        inner,
        account: VecDeque::new(),
        room: VecDeque::new(),
        dues: VecDeque::new(),
        audio: VecDeque::new(),
        challenge: None,
        others: None,
    };
    let answer = if password == PASSWORD {
        hello_on(&mut ws, password_login(name, None, None)).await
    } else {
        // Each login's first step lets the client try one password (it
        // finds out a wrong one itself, from the server's answer), so each
        // counts as a failure until it is proved right: a guess needs no
        // more than the first step, and the server's answer to it comes
        // after it is counted.
        let (_, request) = hermod_opaque::login_start(password).unwrap();
        send(
            &mut ws,
            ClientMessage::LoginStart {
                username: name.into(),
                request,
                protocol: PROTOCOL_VERSION,
                device: None,
                key_device: None,
            },
        )
        .await;
        recv(&mut ws).await
    };
    match answer {
        ServerMessage::Welcome { .. } => "Welcome".into(),
        ServerMessage::LoginChallenge { .. } => "LoginChallenge".into(),
        ServerMessage::Error { message } => message,
        other => format!("{other:?}"),
    }
}

#[tokio::test]
async fn guessing_a_name_locks_one_address_and_slows_the_rest() {
    let server = start_behind_proxy().await;
    // Kim logs in from home first.
    assert_eq!(
        login_from(&server, "198.51.100.7", "Kim", PASSWORD).await,
        "Welcome"
    );
    // Guesses from one address shut that address out (by its own limit
    // first, then by the name's lockout there, which the unit tests show).
    for _ in 0..10 {
        let answer = login_from(&server, "192.0.2.1", "Kim", "wrong password").await;
        assert_eq!(answer, "LoginChallenge");
    }
    let answer = login_from(&server, "192.0.2.1", "Kim", PASSWORD).await;
    assert!(answer.contains("Too many"), "{answer}");
    // Guesses from many addresses only slow the name down...
    let mut n = 2;
    loop {
        let answer = login_from(&server, &format!("192.0.2.{n}"), "Kim", "wrong password").await;
        if answer != "LoginChallenge" {
            assert!(answer.contains("Too many attempts"), "{answer}");
            break;
        }
        n += 1;
        assert!(n < 100, "never slowed");
    }
    // ...and not where Kim logs in from.
    assert_eq!(
        login_from(&server, "198.51.100.7", "Kim", PASSWORD).await,
        "Welcome"
    );
    // Other names are not touched.
    assert_eq!(
        login_from(&server, "192.0.2.250", "Sam", PASSWORD).await,
        "Welcome"
    );
}

/// A login begun before the account was logged out everywhere (or its
/// password changed) cannot finish afterwards, even with the old password.
#[tokio::test]
async fn a_login_begun_before_logging_out_everywhere_does_not_finish() {
    let server = start().await;
    let mut ws = Ws::connect(&server.url).await;
    let (client, request) = hermod_opaque::login_start(PASSWORD).unwrap();
    send(
        &mut ws,
        ClientMessage::LoginStart {
            username: "Kim".into(),
            request,
            protocol: PROTOCOL_VERSION,
            device: None,
            key_device: None,
        },
    )
    .await;
    let ServerMessage::LoginChallenge { response } = recv(&mut ws).await else {
        panic!("no challenge");
    };
    let kim = server.db.login_record("Kim").await.unwrap().unwrap();
    server.db.revoke_all_tokens(kim.account.id).await.unwrap();
    let finalization = client.finish(PASSWORD, &response).unwrap();
    send(&mut ws, ClientMessage::LoginFinish { finalization }).await;
    match recv(&mut ws).await {
        ServerMessage::Error { message } => {
            assert!(message.contains("Start again"), "{message}")
        }
        other => panic!("logged in after all: {other:?}"),
    }
}

#[tokio::test]
async fn x_real_ip_is_believed_only_from_a_trusted_proxy() {
    // Not configured: the header is ignored, so all of these come from
    // one address and the address's own limit runs out.
    let server = start().await;
    let mut refused = false;
    for n in 0..20 {
        let answer = login_from(&server, &format!("192.0.2.{n}"), "Kim", "wrong password").await;
        if answer.contains("Too many") {
            refused = true;
            break;
        }
    }
    assert!(refused, "the header was believed");
}

#[tokio::test]
async fn changes_made_outside_the_server_end_open_connections() {
    // As the command line does: straight to the database.
    let server = start_with(Config {
        domain: "example.org".into(),
        session_check: Duration::from_millis(200),
        ..Config::default()
    })
    .await;
    // A device token revoked behind the server's back ends its device's
    // connection only.
    let url = server.url.clone();
    let device_login = |label: &'static str| {
        let url = url.clone();
        async move {
            let (ws, welcome) =
                first_reply(&url, password_login("Kim", Some(label), Some(label))).await;
            assert!(
                matches!(welcome, ServerMessage::Welcome { .. }),
                "{welcome:?}"
            );
            ws
        }
    };
    let mut phone = device_login("kim-phone").await;
    let mut laptop = device_login("kim-laptop").await;
    let kim_id = server.db.find_user("Kim").await.unwrap().unwrap().id;
    let devices = server.db.devices(kim_id).await.unwrap();
    let phone_token = devices
        .iter()
        .find(|d| d.label == "kim-phone")
        .map(|d| d.id);
    server
        .db
        .revoke_token(phone_token.expect("the phone's token"))
        .await
        .unwrap();
    assert!(ended(&mut phone).await.contains("logged out"));
    send(&mut laptop, ClientMessage::VaultGet).await;
    wait_for(&mut laptop, |m| {
        matches!(m, ServerMessage::Vault { .. }).then_some(())
    })
    .await;

    let mut sam = login(&server.url, "Sam").await;
    let mut ana = login(&server.url, "Ana").await;
    server
        .db
        .set_password("Kim", "a new password")
        .await
        .unwrap();
    assert!(ended(&mut laptop).await.contains("password"));
    server
        .db
        .set_disabled(operator(), "Sam", true)
        .await
        .unwrap();
    assert!(ended(&mut sam).await.contains("disabled"));
    server.db.delete_user("Ana").await.unwrap();
    assert!(ended(&mut ana).await.contains("deleted"));
}

#[tokio::test]
async fn admin_rights_given_or_taken_reach_open_connections() {
    let server = start_with(Config {
        domain: "example.org".into(),
        session_check: Duration::from_millis(200),
        ..Config::default()
    })
    .await;
    let mut kim = login(&server.url, "Kim").await;
    // Made an admin from the command line: told so, with what admins see.
    server.db.set_admin("Kim", true).await.unwrap();
    wait_for(&mut kim, |m| {
        matches!(
            m,
            ServerMessage::AdminChanged {
                role: Some(ServerRole::Admin)
            }
        )
        .then_some(())
    })
    .await;
    wait_for(&mut kim, |m| {
        matches!(m, ServerMessage::AdminState { .. }).then_some(())
    })
    .await;
    // And told when it is taken away.
    server.db.set_admin("Kim", false).await.unwrap();
    wait_for(&mut kim, |m| {
        matches!(m, ServerMessage::AdminChanged { role: None }).then_some(())
    })
    .await;
}

#[tokio::test]
async fn login_rules() {
    let server = start().await;
    let attempt = |user: &'static str, password: &'static str, protocol: u32| {
        let url = server.url.clone();
        async move {
            let msg = Hello::Login {
                username: user.into(),
                password: password.into(),
                protocol,
                device: None,
                key_device: None,
            };
            first_reply(&url, msg).await.1
        }
    };
    let is_error = |m: ServerMessage, needle: &str| matches!(m, ServerMessage::Error { message } if message.contains(needle));

    assert!(is_error(
        attempt("Kim", "wrong password", PROTOCOL_VERSION).await,
        "Wrong address or password."
    ));
    assert!(is_error(
        attempt("Nobody", PASSWORD, PROTOCOL_VERSION).await,
        "Wrong address or password."
    ));
    assert!(is_error(
        attempt("Kim", PASSWORD, PROTOCOL_VERSION + 1).await,
        "protocol"
    ));
    assert!(is_error(
        attempt("Kim@other.example", PASSWORD, PROTOCOL_VERSION).await,
        "another server"
    ));

    // A full address on our own domain works, and so does any case.
    login(&server.url, "kim@EXAMPLE.org").await;
    login(&server.url, "sAM").await;

    server
        .db
        .set_disabled(operator(), "Ana", true)
        .await
        .unwrap();
    assert!(is_error(
        attempt("Ana", PASSWORD, PROTOCOL_VERSION).await,
        "disabled"
    ));

    // A room request before logging in gets nowhere.
    let mut ws = Ws::connect(&server.url).await;
    send_room(
        &mut ws,
        RoomRequest::Directory {
            name: "Kim".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(recv(&mut ws).await, ServerMessage::Error { .. }));
}

fn token_login(token: &str, device: Option<&str>) -> ClientMessage {
    ClientMessage::TokenLogin {
        token: token.into(),
        protocol: PROTOCOL_VERSION,
        device: device.map(Into::into),
        key_device: None,
    }
}

#[tokio::test]
async fn only_fresh_logins_can_delete_and_the_result_survives_lost_delivery_and_name_reuse() {
    use hermod_proto::{
        binding::Id,
        control::settlement::{DeleteAccount, DeletionResult},
        record::Digest,
        wire::{AccountRequest, AccountResult},
    };
    let server = start().await;
    let db = &server.db;
    let kim = db.find_user("Kim").await.unwrap().unwrap();
    let owner = ChannelAdmin::named(db, "Kim").await;
    let token = db
        .issue_token(kim.id, TokenKind::Device, "a device")
        .await
        .unwrap();
    let (mut saved, welcome) = first_reply(&server.url, token_login(&token, None)).await;
    assert!(matches!(welcome, ServerMessage::Welcome { .. }));
    let control = |action| ClientMessage::AccountControl {
        action: Box::new(action),
    };
    let request = Id::fresh();
    send(
        &mut saved,
        control(AccountRequest::DeletionPlan { request }),
    )
    .await;
    assert!(
        matches!(recv(&mut saved).await,ServerMessage::Error{message} if message.contains("password"))
    );
    let mut a = login_as(&server.url, "Kim", "kim-review-01").await.0;
    let mut b = login_as(&server.url, "Kim", "kim-review-02").await.0;
    let mut reviews = Vec::new();
    for (socket, id) in [(&mut a, request), (&mut b, Id::fresh())] {
        send(
            socket,
            control(AccountRequest::DeletionPlan { request: id }),
        )
        .await;
        let ServerMessage::AccountControl { answer } = recv(socket).await else {
            panic!("expected review")
        };
        let AccountResult::DeletionPlan { plan, challenge } = *answer else {
            panic!()
        };
        assert_eq!(plan.plan, request);
        assert_eq!(plan.total, 0);
        reviews.push((plan, challenge));
    }
    assert_eq!(reviews[0].0, reviews[1].0);
    assert_ne!(reviews[0].1, reviews[1].1);
    let request = Id::fresh();
    let confirmation = owner
        .0
        .confirm_deletion(&DeleteAccount {
            reviewed: reviews[0].0.clone(),
            request,
            challenge: reviews[0].1,
            confirmed: true,
        })
        .unwrap();
    let proof = confirmation.digest();
    let lookup = |proof| ClientMessage::DeletionReceipt {
        proof,
        protocol: PROTOCOL_VERSION,
    };
    let finish = control(AccountRequest::DeleteAccount { confirmation });
    assert!(matches!(
        first_reply(&server.url, lookup(proof)).await.1,
        ServerMessage::Error { .. }
    ));
    send(&mut b, finish.clone()).await;
    assert!(matches!(recv(&mut b).await, ServerMessage::Error { .. }));
    assert!(db.find_user("Kim").await.unwrap().is_some());
    send(&mut a, finish).await;
    let reply = recv(&mut a).await;
    let ServerMessage::AccountControl { answer } = &reply else {
        panic!("missing deletion result {reply:?}")
    };
    assert!(
        matches!(**answer,AccountResult::DeletionResult{decision:DeletionResult::Deleted{request:id,..}} if id==request)
    );
    assert!(db.find_user("Kim").await.unwrap().is_none());
    let new = db.create_user("Kim", PASSWORD).await.unwrap().id;
    assert_ne!(kim.id, new);
    assert_eq!(first_reply(&server.url, lookup(proof)).await.1, reply);
    assert!(matches!(
        first_reply(&server.url, lookup(Digest([0; 32]))).await.1,
        ServerMessage::Error { .. }
    ));
    assert_eq!(db.find_user("Kim").await.unwrap().unwrap().id, new);
}

/// Many logins at the same moment: no more than the limit get in, however
/// they interleave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_connection_limit_holds_under_simultaneous_logins() {
    const LIMIT: usize = 20;
    let server = start().await;
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();
    let mut tokens = Vec::new();
    for _ in 0..LIMIT + 6 {
        // Saved logins: password logins are rate limited per address.
        let token = server
            .db
            .issue_token(kim.id, TokenKind::Device, "a device")
            .await
            .unwrap();
        tokens.push(token);
    }
    let tries: Vec<_> = tokens
        .into_iter()
        .map(|token| {
            let url = server.url.clone();
            tokio::spawn(async move { first_reply(&url, token_login(&token, None)).await })
        })
        .collect();
    let mut kept = Vec::new();
    let mut welcomed = 0;
    for t in tries {
        let (ws, reply) = t.await.unwrap();
        match reply {
            ServerMessage::Welcome { .. } => welcomed += 1,
            ServerMessage::Error { message } => {
                assert!(message.contains("connected in"), "{message}")
            }
            other => panic!("unexpected {other:?}"),
        }
        kept.push(ws);
    }
    assert_eq!(welcomed, LIMIT);
}

#[tokio::test]
async fn sign_ups_waiting_for_approval_cannot_log_in() {
    let server = start().await;
    server
        .db
        .create_account(
            "New",
            PASSWORD,
            NewAccount::Pending {
                note: String::new(),
            },
            false,
        )
        .await
        .unwrap();
    let (_, reply) = first_reply(&server.url, password_login("New", None, None)).await;
    assert!(matches!(reply, ServerMessage::Error { message } if message.contains("approve")));
    server.db.approve_signup("New").await.unwrap();
    assert!(matches!(
        first_reply(&server.url, password_login("New", None, None))
            .await
            .1,
        ServerMessage::Welcome { .. }
    ));
}

#[tokio::test]
async fn devices_stay_logged_in_until_forgotten() {
    let server = start().await;
    let (ws, reply) = first_reply(&server.url, password_login("Kim", Some("Laptop"), None)).await;
    let ServerMessage::Welcome {
        device_token: Some(token),
        role: None,
        ..
    } = reply
    else {
        panic!("expected a welcome with a device token, got {reply:?}")
    };
    drop(ws);

    // The saved token logs in, without handing out another.
    let (mut again, reply) = first_reply(&server.url, token_login(&token, None)).await;
    assert!(
        matches!(reply, ServerMessage::Welcome { device_token: None, ref name, .. } if name == "Kim"),
        "{reply:?}"
    );
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();
    assert_eq!(server.db.devices(kim.id).await.unwrap().len(), 1);

    // Logging out for good revokes it.
    send(&mut again, ClientMessage::ForgetDevice { device: None }).await;
    loop {
        match recv(&mut again).await {
            ServerMessage::Notice { message } if message.contains("logged out") => break,
            ServerMessage::Error { message } => panic!("{message}"),
            _ => continue,
        }
    }
    assert!(server.db.devices(kim.id).await.unwrap().is_empty());
    let (_, reply) = first_reply(&server.url, token_login(&token, None)).await;
    assert!(
        matches!(reply, ServerMessage::Error { message } if message.contains("no longer valid"))
    );
}

#[tokio::test]
async fn ending_a_login_ends_its_token_and_keeps_the_device() {
    let server = start().await;
    let device = "aabbccddeeff00112233445566778899";
    let (mut ws, reply) = first_reply(
        &server.url,
        password_login("Kim", Some("Laptop (until it closes)"), Some(device)),
    )
    .await;
    let ServerMessage::Welcome {
        device_token: Some(token),
        ..
    } = reply
    else {
        panic!("expected a welcome with a device token, got {reply:?}")
    };
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();
    assert_eq!(server.db.devices(kim.id).await.unwrap().len(), 1);

    send(&mut ws, ClientMessage::EndLogin).await;
    closed_with(&mut ws).await;
    assert!(server.db.devices(kim.id).await.unwrap().is_empty());
    // The device is still Kim's: nobody else can take its id.
    let sam = server.db.find_user("Sam").await.unwrap().unwrap();
    assert!(
        !server
            .db
            .register_device(device, sam.id, None, true)
            .await
            .unwrap()
    );
    let (_, reply) = first_reply(&server.url, token_login(&token, None)).await;
    assert!(
        matches!(reply, ServerMessage::Error { message } if message.contains("no longer valid"))
    );
}

#[tokio::test]
async fn an_app_asks_for_a_login_link_for_another_device() {
    let server = start().await;
    let mut kim = login(&server.url, "Kim").await;
    send(&mut kim, ClientMessage::LoginLink).await;
    let (token, seconds) = wait_for(&mut kim, |m| match m {
        ServerMessage::LoginToken { token, seconds } => Some((token, seconds)),
        _ => None,
    })
    .await;
    assert_eq!(seconds, 600);
    // A phone logs in with it, as Kim, and sets itself up as a device.
    let (_, reply) = first_reply(&server.url, token_login(&token, Some("Phone"))).await;
    assert!(
        matches!(&reply, ServerMessage::Welcome { name, device_token: Some(_), .. } if name == "Kim"),
        "{reply:?}"
    );
    // Once.
    let (_, reply) = first_reply(&server.url, token_login(&token, None)).await;
    assert!(matches!(reply, ServerMessage::Error { .. }), "{reply:?}");
}

#[tokio::test]
async fn login_links_work_once() {
    let server = start().await;
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();

    // Used without asking to stay logged in: just a login.
    let link = server
        .db
        .issue_token(kim.id, TokenKind::Link, "")
        .await
        .unwrap();
    let (_, reply) = first_reply(&server.url, token_login(&link, None)).await;
    assert!(
        matches!(
            reply,
            ServerMessage::Welcome {
                device_token: None,
                ..
            }
        ),
        "{reply:?}"
    );
    let (_, reply) = first_reply(&server.url, token_login(&link, None)).await;
    assert!(
        matches!(reply, ServerMessage::Error { .. }),
        "a link works once"
    );

    // Used to set up a device: it becomes a device token.
    let link = server
        .db
        .issue_token(kim.id, TokenKind::Link, "")
        .await
        .unwrap();
    let (_, reply) = first_reply(&server.url, token_login(&link, Some("Desk"))).await;
    let ServerMessage::Welcome {
        device_token: Some(device),
        ..
    } = reply
    else {
        panic!("{reply:?}")
    };
    assert_ne!(device, link);
    assert!(matches!(
        first_reply(&server.url, token_login(&device, None)).await.1,
        ServerMessage::Welcome { .. }
    ));
}

// --- administration -------------------------------------------------------

/// Waits for an `AdminState`, skipping other messages.
async fn admin_state(ws: &mut Ws) -> ServerMessage {
    loop {
        match recv(ws).await {
            state @ ServerMessage::AdminState { .. } => return state,
            ServerMessage::Error { message } => panic!("admin request failed: {message}"),
            _ => continue,
        }
    }
}

#[tokio::test]
async fn only_admins_administer() {
    let server = start().await;
    let mut sam = login(&server.url, "Sam").await;
    send(
        &mut sam,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                signups: Some(SignupMode::Open),
                ..Default::default()
            },
        }),
    )
    .await;
    assert!(
        matches!(recv_event(&mut sam).await, ServerMessage::Error { message } if message.contains("Only server staff"))
    );
    assert_eq!(server.db.signup_mode().await.unwrap(), SignupMode::Closed);

    // Admin rights are checked on every request, not only at login.
    server.db.set_admin("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    assert!(
        matches!(
            admin_state(&mut kim).await,
            ServerMessage::AdminState { .. }
        ),
        "admins get the state at login"
    );
    server.db.set_admin("Kim", false).await.unwrap();
    send(&mut kim, ClientMessage::Admin(AdminRequest::State)).await;
    assert!(
        matches!(recv_event(&mut kim).await, ServerMessage::Error { message } if message.contains("Only server staff"))
    );
}

/// Waits for an error saying `says` on an account connection.
async fn admin_refused(ws: &mut Ws, says: &str) {
    loop {
        if let ServerMessage::Error { message } = recv_event(ws).await {
            assert!(message.contains(says), "{message}");
            return;
        }
    }
}

#[tokio::test]
async fn owners_run_the_server_and_choose_its_admins() {
    use hermod_proto::moderation::Policy;
    let server = start().await;
    server.db.set_admin("Sam", true).await.unwrap();
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = login(&server.url, "Sam").await;

    // An admin who is not an owner cannot change the server itself.
    for request in [
        AdminRequest::SetSettings {
            change: SettingsChange {
                signups: Some(SignupMode::Open),
                ..Default::default()
            },
        },
        AdminRequest::SetSettings {
            change: SettingsChange {
                talk_seconds: Some(20),
                ..Default::default()
            },
        },
        AdminRequest::SetRole {
            name: "Ana".into(),
            role: Some(ServerRole::Admin),
        },
        AdminRequest::CancelRestart,
    ] {
        send(&mut sam, ClientMessage::Admin(request)).await;
        admin_refused(&mut sam, "Only server Owners").await;
    }
    // Nor disable an owner.
    send(
        &mut sam,
        ClientMessage::Admin(AdminRequest::Disable { name: "Kim".into() }),
    )
    .await;
    admin_refused(&mut sam, "is a server Owner").await;

    // Over ten minutes is refused.
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                talk_seconds: Some(601),
                ..Default::default()
            },
        }),
    )
    .await;
    admin_refused(&mut kim.ws, "the talk time limit can be").await;
    // The owner names the server: everyone hears, and new logins are
    // welcomed with it.
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                name: Some(" Hilltop ".into()),
                ..Default::default()
            },
        }),
    )
    .await;
    wait_for(&mut sam, |m| {
        matches!(m, ServerMessage::ServerName { name: Some(n) } if n == "Hilltop").then_some(())
    })
    .await;
    // The owner sets the longest turn, ten minutes at most: admins see it,
    // and channels open with it.
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                talk_seconds: Some(600),
                ..Default::default()
            },
        }),
    )
    .await;
    wait_for(&mut kim.ws, |m| {
        matches!(m, ServerMessage::AdminState { settings, .. } if settings.talk_seconds == 600 && settings.name.as_deref() == Some("Hilltop"))
            .then_some(())
    })
    .await;
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                talk_seconds: Some(20),
                ..Default::default()
            },
        }),
    )
    .await;
    wait_for(&mut kim.ws, |m| {
        matches!(m, ServerMessage::AdminState { settings, .. } if settings.talk_seconds == 20)
            .then_some(())
    })
    .await;
    assert_eq!(
        server.db.setting("talk_seconds").await.unwrap().as_deref(),
        Some("20")
    );
    let admin = ChannelAdmin::local(&server.db).await;
    let room = channel_room("Hiking");
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&room)),
            rules: Some(admin.sign_policy(&Policy {
                room: room.clone(),
                version: 1,
                talk_limit: 60,
                ..Policy::default()
            })),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    let open = kim.open_request(&channel, None);
    send_room(&mut kim.ws, open).await;
    match recv_room(&mut kim.ws).await {
        // The channel's own limit is longer: the server's counts.
        RoomEvent::Opened { talk_limit, .. } => assert_eq!(talk_limit, 20),
        other => panic!("expected opened, got {other:?}"),
    }

    // The owner makes Ana an admin; she hears at once.
    let mut ana = login(&server.url, "Ana").await;
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetRole {
            name: "Ana".into(),
            role: Some(ServerRole::Admin),
        }),
    )
    .await;
    wait_for(&mut ana, |m| {
        matches!(
            m,
            ServerMessage::AdminChanged {
                role: Some(ServerRole::Admin)
            }
        )
        .then_some(())
    })
    .await;
    // An owner's role is not taken.
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetRole {
            name: "Kim".into(),
            role: None,
        }),
    )
    .await;
    admin_refused(&mut kim.ws, "is a server Owner").await;
}

#[tokio::test]
async fn a_channel_starts_with_first_rules_only_its_admin_signed() {
    use hermod_proto::moderation::Policy;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let admin = ChannelAdmin::local(&server.db).await;
    let room = channel_room("Hiking");
    let rules = |private| Policy {
        room: room.clone(),
        version: 1,
        talk_limit: 12,
        private,
        ..Policy::default()
    };
    // Rules for an invite-only channel, or signed by someone else.
    for policy in [
        admin.sign_policy(&rules(true)),
        ChannelAdmin::generate().sign_policy(&rules(false)),
    ] {
        send_room(
            &mut kim.ws,
            RoomRequest::ChannelCreate {
                federated: false,
                name: "Hiking".into(),
                roster: Some(admin.first(&room)),
                rules: Some(policy),
            },
        )
        .await;
        assert!(
            matches!(recv_room(&mut kim.ws).await, RoomEvent::Error { message, .. } if message.contains("first staff list or rules"))
        );
    }
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&room)),
            rules: Some(admin.sign_policy(&rules(false))),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    let open = kim.open_request(&channel, None);
    send_room(&mut kim.ws, open).await;
    match recv_room(&mut kim.ws).await {
        RoomEvent::Opened {
            talk_limit,
            channel: Some(state),
            ..
        } => {
            assert_eq!(talk_limit, 12);
            let taken = state.policy.and_then(|p| p.open(&[admin.admin()], 1));
            assert_eq!(taken.map(|p| p.talk_limit), Some(12));
        }
        other => panic!("expected opened, got {other:?}"),
    }
}

#[tokio::test]
async fn admins_approve_sign_ups_and_disable_accounts() {
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    admin_state(&mut kim).await;

    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                signups: Some(SignupMode::Approval),
                ..Default::default()
            },
        }),
    )
    .await;
    let ServerMessage::AdminState { settings, .. } = admin_state(&mut kim).await else {
        unreachable!()
    };
    assert_eq!(settings.signups, SignupMode::Approval);

    server
        .db
        .create_account(
            "Bo",
            PASSWORD,
            NewAccount::Pending {
                note: "hello".into(),
            },
            false,
        )
        .await
        .unwrap();
    send(&mut kim, ClientMessage::Admin(AdminRequest::State)).await;
    let ServerMessage::AdminState {
        pending, accounts, ..
    } = admin_state(&mut kim).await
    else {
        unreachable!()
    };
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].note, "hello");
    assert!(
        accounts.iter().all(|a| a.name != "Bo"),
        "not an account until approved"
    );

    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::Approve { name: "bo".into() }),
    )
    .await;
    let ServerMessage::AdminState {
        pending, accounts, ..
    } = admin_state(&mut kim).await
    else {
        unreachable!()
    };
    assert!(pending.is_empty());
    assert!(accounts.iter().any(|a| a.name == "Bo"));

    // Disabling someone ends their session at once, and they drop out of
    // the directory, so the others in their conversations take them out.
    let secret = AccountSecret::generate();
    let mut sam = connect(&server.url, "Sam").await;
    send(
        &mut sam.ws,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    wait_for(&mut sam.ws, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;
    send_room(
        &mut sam.ws,
        RoomRequest::Directory {
            name: "Sam".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::DirectoryEntry {
            identity: Some(_),
            ..
        }
    ));

    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::Disable { name: "Sam".into() }),
    )
    .await;
    let ServerMessage::AdminState { accounts, .. } = admin_state(&mut kim).await else {
        unreachable!()
    };
    assert!(accounts.iter().any(|a| a.name == "Sam" && a.disabled));
    assert!(
        matches!(recv_event(&mut sam.ws).await, ServerMessage::Error { message } if message.contains("disabled"))
    );
    // Loss of login and visibility is reversible. No removal proof
    // goes to someone looking up a disabled account.
    send_room(
        &mut kim,
        RoomRequest::Directory {
            name: "Sam".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim).await,
        RoomEvent::DirectoryEntry {
            identity: None,
            closed: None,
            ..
        }
    ));
    assert!(
        server
            .db
            .closure("sam@example.org")
            .await
            .unwrap()
            .is_none()
    );
    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::Enable { name: "Sam".into() }),
    )
    .await;
    let ServerMessage::AdminState { accounts, .. } = admin_state(&mut kim).await else {
        unreachable!()
    };
    assert!(accounts.iter().any(|a| a.name == "Sam" && !a.disabled));
    send_room(
        &mut kim,
        RoomRequest::Directory {
            name: "Sam".into(),
            fresh: true,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim).await,
        RoomEvent::DirectoryEntry {
            identity: Some(_),
            closed: None,
            ..
        }
    ));
    // Admins cannot lock themselves out.
    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::Disable { name: "Kim".into() }),
    )
    .await;
    assert!(
        matches!(recv_event(&mut kim).await, ServerMessage::Error { message } if message.contains("your own"))
    );
}

// --- identity, devices, vault, inbox ----------------------------------------

#[tokio::test]
async fn identities_and_signed_devices_are_published() {
    let server = start().await;
    let secret = AccountSecret::generate();
    let (mut pc, welcome) = login_as(&server.url, "Kim", "kim-pc-0001").await;
    assert!(
        matches!(&welcome, ServerMessage::Welcome { identity: None, devices, .. } if devices.is_empty())
    );

    // A device cannot certify itself before the account has keys.
    let cert = secret.certify("kim@example.org", "kim-pc-0001", &[1; 32]);
    send(&mut pc, ClientMessage::SetDevice { cert: cert.clone() }).await;
    assert!(
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("keys first"))
    );

    // Keys whose signature is off are refused.
    let mut forged = secret.identity_info();
    forged.inbox_key[0] ^= 1;
    send(
        &mut pc,
        ClientMessage::SetIdentity {
            identity: forged,
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    assert!(
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("are not valid"))
    );

    send(
        &mut pc,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    wait_for(&mut pc, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;
    send(&mut pc, ClientMessage::SetDevice { cert: cert.clone() }).await;
    let devices = wait_for(&mut pc, |m| match m {
        ServerMessage::Devices { devices, .. } => Some(devices),
        _ => None,
    })
    .await;
    assert_eq!(devices, std::slice::from_ref(&cert));

    // A second device sees the keys and devices at login, and cannot pass
    // off a certificate made for another device or account.
    let (mut phone, welcome) = login_as(&server.url, "Kim", "kim-phone-01").await;
    let ServerMessage::Welcome {
        identity, devices, ..
    } = &welcome
    else {
        unreachable!()
    };
    assert_eq!(identity.as_ref(), Some(&secret.identity_info()));
    assert_eq!(devices, std::slice::from_ref(&cert));
    send(&mut phone, ClientMessage::SetDevice { cert: cert.clone() }).await;
    assert!(
        matches!(recv(&mut phone).await, ServerMessage::Error { message } if message.contains("not for this device"))
    );
    let other = AccountSecret::generate().certify("kim@example.org", "kim-phone-01", &[2; 32]);
    send(&mut phone, ClientMessage::SetDevice { cert: other }).await;
    assert!(matches!(
        recv(&mut phone).await,
        ServerMessage::Error { .. }
    ));
    let phone_cert = secret.certify("kim@example.org", "kim-phone-01", &[2; 32]);
    send(&mut phone, ClientMessage::SetDevice { cert: phone_cert }).await;
    let devices = wait_for(&mut pc, |m| match m {
        ServerMessage::Devices { devices, .. } => Some(devices),
        _ => None,
    })
    .await;
    assert_eq!(devices.len(), 2, "the PC hears about the phone");

    // Anyone logged in can look the account up.
    send_room(
        &mut phone,
        RoomRequest::Directory {
            name: "kim@example.org".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    let RoomEvent::DirectoryEntry {
        name,
        identity,
        devices,
        device_list: _,
        profile: None,
        ..
    } = recv_room(&mut phone).await
    else {
        panic!()
    };
    assert_eq!(name, "Kim");
    assert_eq!(identity, Some(secret.identity_info()));
    assert_eq!(devices.len(), 2);
    send_room(
        &mut phone,
        RoomRequest::Directory {
            name: "Nobody".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut phone).await,
        RoomEvent::DirectoryEntry { identity: None, .. }
    ));

    // Other keys are not taken without asking to start over: the answer is
    // the keys the account has.
    let fresh = AccountSecret::generate();
    send(
        &mut phone,
        ClientMessage::SetIdentity {
            identity: fresh.identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    let kept = wait_for(&mut phone, |m| match m {
        ServerMessage::IdentityChanged { identity } => Some(identity),
        _ => None,
    })
    .await;
    assert_eq!(kept, secret.identity_info());

    // Starting over: new keys, every old certificate is dropped, and the
    // other devices are logged out, saved logins included.
    send(
        &mut phone,
        ClientMessage::SetIdentity {
            identity: fresh.identity_info(),
            replace: true,
            device: None,
            device_list: None,
        },
    )
    .await;
    // The PC is told, and logged out.
    loop {
        match tokio::time::timeout(WAIT, pc.inner.next())
            .await
            .expect("timed out waiting for the PC to be logged out")
        {
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
            _ => continue,
        }
    }
    let devices = wait_for(&mut phone, |m| match m {
        ServerMessage::Devices { devices, .. } => Some(devices),
        _ => None,
    })
    .await;
    assert!(devices.is_empty());
}

#[tokio::test]
async fn signed_device_lists_are_kept_as_they_come_and_never_go_back() {
    use hermod_proto::keys::DeviceEntry;
    let server = start().await;
    let secret = AccountSecret::generate();
    let (mut pc, _) = login_as(&server.url, "Kim", "kim-pc-0001").await;
    let entry = |device: &str, key: u8| DeviceEntry {
        device: device.into(),
        key: vec![key; 32],
    };
    let list = |version: u64, devices: Vec<DeviceEntry>| {
        secret.sign_device_list("kim@example.org", version, devices)
    };
    let devices_now = |m| match m {
        ServerMessage::Devices { device_list, .. } => Some(device_list),
        _ => None,
    };

    // Not before the account has keys.
    send(
        &mut pc,
        ClientMessage::SetDeviceList {
            list: list(1, vec![entry("kim-pc-0001", 1)]),
        },
    )
    .await;
    assert!(
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("keys first"))
    );
    send(
        &mut pc,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    assert_eq!(wait_for(&mut pc, devices_now).await, None);

    // Signed by another key, or for another account: refused.
    for forged in [
        AccountSecret::generate().sign_device_list(
            "kim@example.org",
            1,
            vec![entry("kim-pc-0001", 1)],
        ),
        secret.sign_device_list("sam@example.org", 1, vec![entry("kim-pc-0001", 1)]),
    ] {
        send(&mut pc, ClientMessage::SetDeviceList { list: forged }).await;
        assert!(
            matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("not signed by this account"))
        );
    }

    // The account's own list is kept as it came and sent to its devices.
    let first = list(1, vec![entry("kim-pc-0001", 1)]);
    send(
        &mut pc,
        ClientMessage::SetDeviceList {
            list: first.clone(),
        },
    )
    .await;
    assert_eq!(wait_for(&mut pc, devices_now).await, Some(first.clone()));
    let second = list(2, vec![entry("kim-pc-0001", 1), entry("kim-phone-01", 2)]);
    send(
        &mut pc,
        ClientMessage::SetDeviceList {
            list: second.clone(),
        },
    )
    .await;
    assert_eq!(wait_for(&mut pc, devices_now).await, Some(second.clone()));

    // An older list, or the same version again, changes nothing: the
    // answer is the list the server has.
    for stale in [first, list(2, vec![entry("kim-pc-0001", 1)])] {
        send(&mut pc, ClientMessage::SetDeviceList { list: stale }).await;
        assert_eq!(wait_for(&mut pc, devices_now).await, Some(second.clone()));
    }

    // It comes with the account's keys at login and in the directory,
    // and whoever gets it can check it against the identity key.
    let (mut phone, welcome) = login_as(&server.url, "Kim", "kim-phone-01").await;
    let ServerMessage::Welcome { device_list, .. } = welcome else {
        unreachable!()
    };
    assert_eq!(device_list, Some(second.clone()));
    let mut sam = connect(&server.url, "Sam").await;
    send_room(
        &mut sam.ws,
        RoomRequest::Directory {
            name: "KIM".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    let RoomEvent::DirectoryEntry {
        identity,
        device_list,
        ..
    } = recv_room(&mut sam.ws).await
    else {
        panic!()
    };
    let opened = device_list
        .expect("the list")
        .open(&identity.expect("the keys").identity_key)
        .expect("signed by the account");
    assert_eq!(opened.version, 2);
    assert!(opened.has("kim-phone-01", &[2; 32]) && !opened.has("kim-phone-01", &[3; 32]));

    // New keys start the list over: the old one was signed by the old key.
    let fresh = AccountSecret::generate();
    send(
        &mut phone,
        ClientMessage::SetIdentity {
            identity: fresh.identity_info(),
            replace: true,
            device: None,
            device_list: None,
        },
    )
    .await;
    assert_eq!(wait_for(&mut phone, devices_now).await, None);
    send(
        &mut phone,
        ClientMessage::SetDeviceList {
            list: fresh.sign_device_list("kim@example.org", 1, vec![entry("kim-phone-01", 2)]),
        },
    )
    .await;
    assert!(wait_for(&mut phone, devices_now).await.is_some());

    // Keys that come with this device's certificate and their device list
    // are kept with them at once: nobody finds the keys without the list.
    let newer = AccountSecret::generate();
    let cert = newer.certify("kim@example.org", "kim-phone-01", &[2; 32]);
    let with_keys = newer.sign_device_list("kim@example.org", 2, vec![entry("kim-phone-01", 2)]);
    // A list the new keys did not sign is refused, and nothing changes.
    send(
        &mut phone,
        ClientMessage::SetIdentity {
            identity: newer.identity_info(),
            replace: true,
            device: Some(cert.clone()),
            device_list: Some(fresh.sign_device_list(
                "kim@example.org",
                2,
                vec![entry("kim-phone-01", 2)],
            )),
        },
    )
    .await;
    assert!(
        matches!(recv(&mut phone).await, ServerMessage::Error { message } if message.contains("not signed by these keys"))
    );
    send(
        &mut phone,
        ClientMessage::SetIdentity {
            identity: newer.identity_info(),
            replace: true,
            device: Some(cert.clone()),
            device_list: Some(with_keys.clone()),
        },
    )
    .await;
    let (certs, list) = wait_for(&mut phone, |m| match m {
        ServerMessage::Devices {
            devices,
            device_list,
        } => Some((devices, device_list)),
        _ => None,
    })
    .await;
    assert_eq!(certs, vec![cert]);
    assert_eq!(list, Some(with_keys.clone()));
    send_room(
        &mut sam.ws,
        RoomRequest::Directory {
            name: "Kim".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    let RoomEvent::DirectoryEntry {
        identity,
        device_list,
        ..
    } = recv_room(&mut sam.ws).await
    else {
        panic!()
    };
    assert_eq!(
        identity.map(|i| i.identity_key),
        Some(newer.identity_info().identity_key)
    );
    assert_eq!(device_list, Some(with_keys));
}

#[tokio::test]
async fn names_are_the_same_however_they_are_written() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    // An account is found whatever the case of its name, letters outside
    // ASCII included, and a name that only looks different is the same.
    server
        .db
        .create_user("\u{c9}milie", PASSWORD)
        .await
        .unwrap();
    assert!(
        server
            .db
            .create_user("\u{e9}milie", PASSWORD)
            .await
            .is_err(),
        "the same name in another case is taken"
    );
    let (mut emilie, _) = login_as(&server.url, "\u{c9}milie", "emilie-pc-01").await;
    send(
        &mut emilie,
        ClientMessage::SetIdentity {
            identity: AccountSecret::generate().identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    wait_for(&mut emilie, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;
    for spelling in ["\u{e9}milie", "\u{c9}MILIE", "E\u{301}milie@example.org"] {
        send_room(
            &mut kim.ws,
            RoomRequest::Directory {
                name: spelling.into(),
                fresh: false,
                log_size: None,
            },
        )
        .await;
        let RoomEvent::DirectoryEntry { name, .. } = recv_room(&mut kim.ws).await else {
            panic!()
        };
        assert_eq!(name, "\u{c9}milie", "{spelling}");
    }

    // A channel is one channel under every spelling of its name.
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Caf\u{e9}  Lounge".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    let RoomEvent::Channel { name, created, .. } = recv_room(&mut kim.ws).await else {
        panic!()
    };
    assert!(created);
    let name = name.unwrap();
    for spelling in ["CAF\u{c9} LOUNGE", " cafe\u{301} lounge "] {
        assert_eq!(
            RoomKey::for_channel(spelling, "example.org", hermod_proto::Reach::Local).id(),
            RoomKey::for_channel(&name, "example.org", hermod_proto::Reach::Local).id(),
            "{spelling}"
        );
        send_room(
            &mut kim.ws,
            RoomRequest::ChannelFind {
                reach: None,
                name: spelling.into(),
            },
        )
        .await;
        assert_eq!(
            recv_room(&mut kim.ws).await,
            RoomEvent::Channel {
                local: true,
                query: spelling.into(),
                name: Some(name.clone()),
                created: false,
                invite_only: false,
                problem: None,
            }
        );
        send_room(
            &mut kim.ws,
            RoomRequest::ChannelCreate {
                federated: false,
                name: spelling.into(),
                roster: None,
                rules: None,
            },
        )
        .await;
        assert!(matches!(
            recv_room(&mut kim.ws).await,
            RoomEvent::Channel { created: false, .. }
        ));
    }
}

#[tokio::test]
async fn new_devices_are_linked_by_one_the_account_has() {
    let server = start().await;
    let secret = AccountSecret::generate();
    let (mut pc, _) = login_as(&server.url, "Kim", "kim-pc-0001").await;
    let (mut phone, _) = login_as(&server.url, "Kim", "kim-phone-01").await;

    // Nothing waits yet.
    send(&mut pc, ClientMessage::LinkFetch).await;
    assert!(
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("No new device"))
    );

    // The phone shows a code and waits; the PC hears so.
    let code = hermod_e2ee::link_code();
    let waiting = Link::start("kim@example.org", &code);
    send(
        &mut phone,
        ClientMessage::LinkStart {
            message: waiting.message.clone(),
        },
    )
    .await;
    wait_for(&mut pc, |m| {
        matches!(m, ServerMessage::LinkWaiting).then_some(())
    })
    .await;
    // Another account's devices cannot fetch it.
    let mut sam = login(&server.url, "Sam").await;
    send(&mut sam, ClientMessage::LinkFetch).await;
    assert!(matches!(recv(&mut sam).await, ServerMessage::Error { .. }));

    // The person types the code on the PC.
    send(&mut pc, ClientMessage::LinkFetch).await;
    let theirs = wait_for(&mut pc, |m| match m {
        ServerMessage::LinkPending { message } => Some(message),
        _ => None,
    })
    .await;
    let linking = Link::start("kim@example.org", &code);
    let message = linking.message.clone();
    let sealed = linking.send(&theirs, &secret).unwrap();
    send(&mut pc, ClientMessage::LinkAnswer { message, sealed }).await;
    let (message, sealed) = wait_for(&mut phone, |m| match m {
        ServerMessage::LinkAnswered { message, sealed } => Some((message, sealed)),
        _ => None,
    })
    .await;
    assert_eq!(
        waiting.receive(&message, &sealed).unwrap().to_bytes(),
        secret.to_bytes()
    );

    // Used once.
    send(
        &mut pc,
        ClientMessage::LinkAnswer {
            message: vec![1],
            sealed: vec![2],
        },
    )
    .await;
    assert!(
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("no longer waiting"))
    );
}

#[tokio::test]
async fn vaults_sync_between_devices() {
    let server = start().await;
    let mut pc = login_as(&server.url, "Kim", "kim-pc-0001").await.0;
    let mut phone = login_as(&server.url, "Kim", "kim-phone-01").await.0;

    send(&mut pc, ClientMessage::VaultGet).await;
    assert_eq!(
        recv(&mut pc).await,
        ServerMessage::Vault {
            version: 0,
            data: None
        }
    );
    send(
        &mut pc,
        ClientMessage::VaultPut {
            version: 0,
            data: b"sealed one".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv(&mut pc).await,
        ServerMessage::VaultSaved { version: 1 }
    );
    assert_eq!(
        recv(&mut phone).await,
        ServerMessage::VaultChanged { version: 1 }
    );

    // A device saving over a version it has not seen is told what is there.
    send(
        &mut phone,
        ClientMessage::VaultPut {
            version: 0,
            data: b"stale".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv(&mut phone).await,
        ServerMessage::VaultConflict {
            version: 1,
            data: Some(b"sealed one".to_vec())
        }
    );
    send(
        &mut phone,
        ClientMessage::VaultPut {
            version: 1,
            data: b"sealed two".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv(&mut phone).await,
        ServerMessage::VaultSaved { version: 2 }
    );
    assert_eq!(
        recv(&mut pc).await,
        ServerMessage::VaultChanged { version: 2 }
    );

    // Other accounts' vaults are their own.
    let mut sam = login(&server.url, "Sam").await;
    send(&mut sam, ClientMessage::VaultGet).await;
    assert_eq!(
        recv(&mut sam).await,
        ServerMessage::Vault {
            version: 0,
            data: None
        }
    );
}

#[tokio::test]
async fn read_marks_sync_between_devices() {
    let server = start().await;
    let mut pc = login_as(&server.url, "Kim", "kim-pc-0001").await.0;
    let mut phone = login_as(&server.url, "Kim", "kim-phone-01").await.0;

    send(&mut pc, ClientMessage::MarksGet).await;
    assert_eq!(
        recv(&mut pc).await,
        ServerMessage::Marks {
            version: 0,
            data: None
        }
    );
    send(
        &mut pc,
        ClientMessage::MarksPut {
            version: 0,
            data: b"sealed marks".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv(&mut pc).await,
        ServerMessage::MarksSaved { version: 1 }
    );
    assert_eq!(
        recv(&mut phone).await,
        ServerMessage::MarksChanged { version: 1 }
    );
    // The device that saved is not told of its own save.
    send(&mut pc, ClientMessage::MarksGet).await;
    assert_eq!(
        recv(&mut pc).await,
        ServerMessage::Marks {
            version: 1,
            data: Some(b"sealed marks".to_vec())
        }
    );

    // A stale save is told what is there; the vault is not touched.
    send(
        &mut phone,
        ClientMessage::MarksPut {
            version: 0,
            data: b"stale".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv(&mut phone).await,
        ServerMessage::MarksConflict {
            version: 1,
            data: Some(b"sealed marks".to_vec())
        }
    );
    send(&mut phone, ClientMessage::VaultGet).await;
    assert_eq!(
        recv(&mut phone).await,
        ServerMessage::Vault {
            version: 0,
            data: None
        }
    );

    // Marks too large are refused.
    send(
        &mut phone,
        ClientMessage::MarksPut {
            version: 1,
            data: vec![0; hermod_proto::MAX_MARKS + 1],
        },
    )
    .await;
    assert!(
        matches!(recv(&mut phone).await, ServerMessage::Error { message } if message.contains("too large"))
    );

    // Other accounts' marks are their own.
    let mut sam = login(&server.url, "Sam").await;
    send(&mut sam, ClientMessage::MarksGet).await;
    assert_eq!(
        recv(&mut sam).await,
        ServerMessage::Marks {
            version: 0,
            data: None
        }
    );
}

/// What the server says next of the account's other connections.
async fn others_connected(ws: &mut Ws) -> bool {
    loop {
        if let Some(others) = ws.others.take() {
            return others;
        }
        assert!(ws.pull(WAIT).await, "timed out waiting for others");
    }
}

#[tokio::test]
async fn read_notes_go_to_the_accounts_other_connections_and_nowhere_else() {
    let server = start().await;
    let mut pc = login_as(&server.url, "Kim", "kim-pc-0001").await.0;
    let mut sam = login(&server.url, "Sam").await;
    // Alone, a device is told nothing.
    send(&mut pc, ClientMessage::MarksGet).await;
    recv(&mut pc).await;
    assert_eq!(pc.others, None);
    let mut phone = login_as(&server.url, "Kim", "kim-phone-01").await.0;
    assert!(others_connected(&mut pc).await);
    assert!(others_connected(&mut phone).await);

    let note = vec![7; hermod_proto::MARKS_NOTE];
    send(&mut pc, ClientMessage::MarksNote { data: note.clone() }).await;
    assert_eq!(
        recv(&mut phone).await,
        ServerMessage::MarksNote { data: note }
    );
    // Not back to the device that sent it, nor to anyone else.
    quiet(&mut pc).await;
    assert!(pc.account.is_empty(), "{:?}", pc.account);
    quiet(&mut sam).await;
    assert!(sam.account.is_empty(), "{:?}", sam.account);

    // A note of another size is refused.
    send(&mut pc, ClientMessage::MarksNote { data: vec![7; 100] }).await;
    assert!(
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("256 bytes"))
    );

    // Once the phone is gone, the device is alone again.
    drop(phone);
    assert!(!others_connected(&mut pc).await);
}

#[tokio::test]
async fn notes_for_one_account_are_rate_limited() {
    let server = start().await;
    let mut sam = connect(&server.url, "Sam").await;
    let deliver = |to: &str| RoomRequest::Deliver {
        to: to.into(),
        data: inbox_note(b"note"),
    };
    let mut delivered = 0;
    loop {
        send_room(&mut sam.ws, deliver("Kim")).await;
        match recv_room(&mut sam.ws).await {
            RoomEvent::Delivered { .. } => delivered += 1,
            RoomEvent::Error {
                room: None,
                request: None,
                message,
            } => {
                assert!(message.contains("Too many requests"), "{message}");
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(delivered <= 100, "no limit");
    }
    assert_eq!(delivered, 20);
    // Someone else can still be reached.
    send_room(&mut sam.ws, deliver("Ana")).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Delivered { .. }
    ));
}

#[tokio::test]
async fn notes_wait_in_the_inbox_and_reach_every_device() {
    let server = start().await;
    let mut sam = connect(&server.url, "Sam").await;

    // Kim is offline: the note waits.
    send_room(
        &mut sam.ws,
        RoomRequest::Deliver {
            to: "Kim".into(),
            data: inbox_note(b"sealed invite"),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Delivered { to: "Kim".into() }
    );
    let (mut pc, _) = login_as(&server.url, "Kim", "kim-pc-0001").await;
    let item = wait_for(&mut pc, |m| match m {
        ServerMessage::Inbox { mut items } => Some(items.remove(0)),
        _ => None,
    })
    .await;
    assert_eq!(item.data, inbox_note(b"sealed invite"));

    // Online, every device gets the next one at once.
    let (mut phone, _) = login_as(&server.url, "Kim", "kim-phone-01").await;
    wait_for(&mut phone, |m| {
        matches!(m, ServerMessage::Inbox { .. }).then_some(())
    })
    .await;
    send_room(
        &mut sam.ws,
        RoomRequest::Deliver {
            to: "kim@example.org".into(),
            data: inbox_note(b"second"),
        },
    )
    .await;
    recv_room(&mut sam.ws).await;
    for ws in [&mut pc, &mut phone] {
        let items = wait_for(ws, |m| match m {
            ServerMessage::Inbox { items } => Some(items),
            _ => None,
        })
        .await;
        assert_eq!(items[0].data, inbox_note(b"second"));
    }

    // Read notes are deleted.
    send(&mut pc, ClientMessage::InboxAck { id: item.id }).await;
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();
    // Once the server has taken the acknowledgment: on a busy machine,
    // later than any fixed wait.
    let mut left = server.db.inbox(kim.id).await.unwrap().len();
    for _ in 0..250 {
        if left == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        left = server.db.inbox(kim.id).await.unwrap().len();
    }
    assert_eq!(left, 1);

    // Nobody to deliver to, or a note that is not the size every inbox
    // note is: shorter, as an invitation that says how long a channel's
    // name is, or longer.
    send_room(
        &mut sam.ws,
        RoomRequest::Deliver {
            to: "Nobody".into(),
            data: inbox_note(b"x"),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { .. }
    ));
    for size in [hermod_proto::MAX_NOTE - 1, hermod_proto::MAX_NOTE + 1] {
        send_room(
            &mut sam.ws,
            RoomRequest::Deliver {
                to: "Kim".into(),
                data: vec![0; size],
            },
        )
        .await;
        assert!(
            matches!(recv_room(&mut sam.ws).await, RoomEvent::Error { room: None, request: None, message } if message.contains("not the size every note is")),
            "{size}"
        );
    }
}

#[tokio::test]
async fn rooms_open_only_with_their_key() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();

    // Signing someone else's challenge, or claiming an id with a key of
    // one's own, gets nowhere.
    let mut stolen = kim.open_request(&key, None);
    if let RoomRequest::Open { proof, .. } = &mut stolen {
        *proof = key.prove(&sam.challenge);
    }
    send_room(&mut kim.ws, stolen).await;
    assert!(
        matches!(recv_room(&mut kim.ws).await, RoomEvent::Error { room: None, request: None, message } if message.contains("do not have access"))
    );
    let other = RoomKey::random();
    let squat = RoomRequest::Open {
        hub: None,
        at: None,
        room: key.id(),
        auth_key: other.auth_key(),
        proof: other.prove(&kim.challenge),
        watch: None,
        accept: None,
        keep: None,
    };
    send_room(&mut kim.ws, squat).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Error { .. }
    ));
    send_room(
        &mut kim.ws,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: None,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut kim.ws).await, RoomEvent::Rejected { .. }),
        "not open"
    );

    // With the key: in, and the room's others are told only a number.
    let kim_sub = kim.open(&key).await;
    let open = sam.open_request(&key, None);
    send_room(&mut sam.ws, open).await;
    let RoomEvent::Opened {
        sub: sam_sub,
        exists: false,
        others,
        ..
    } = recv_room(&mut sam.ws).await
    else {
        panic!()
    };
    assert_eq!(others, [kim_sub]);
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Joined {
            room: key.id(),
            sub: sam_sub
        }
    );

    // Leaving tells the others.
    send_room(&mut sam.ws, RoomRequest::Leave { room: key.id() }).await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Left {
            room: key.id(),
            sub: sam_sub
        }
    );
}

#[tokio::test]
async fn room_groups_are_kept_in_order() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    sam.open(&key).await;
    recv_room(&mut kim.ws).await; // Sam joined

    send_room(
        &mut kim.ws,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::State {
            room: key.id(),
            epoch: None,
            commits: vec![],
            group_info: None
        }
    );
    let create = |info: &[u8]| RoomRequest::Create {
        room: key.id(),
        group_info: info.to_vec(),
        closable: true,
    };
    send_room(&mut kim.ws, create(b"info 0")).await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted {
            room: key.id(),
            epoch: 0
        }
    );
    send_room(&mut sam.ws, create(b"mine")).await;
    assert!(
        matches!(recv_room(&mut sam.ws).await, RoomEvent::Rejected { .. }),
        "started once"
    );

    // The first commit for an epoch wins; the other side hears it.
    let commit = |epoch: u64, data: &[u8]| RoomRequest::Commit {
        room: key.id(),
        epoch,
        commit: data.to_vec(),
        group_info: [b"info after ".as_slice(), data].concat(),
        dues: Vec::new(),
    };
    send_room(&mut sam.ws, commit(0, b"sam joins")).await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Accepted {
            room: key.id(),
            epoch: 1
        }
    );
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Committed {
            room: key.id(),
            epoch: 0,
            commit: b"sam joins".to_vec(),
            accept: None,
        }
    );
    send_room(&mut kim.ws, commit(0, b"late")).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Rejected { .. }
    ));

    // A device that was away catches up from its epoch, or joins afresh.
    send_room(
        &mut kim.ws,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: Some(0),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::State {
            room: key.id(),
            epoch: Some(1),
            commits: vec![RoomCommit {
                epoch: 0,
                commit: b"sam joins".to_vec(),
                accept: None,
            }],
            group_info: None
        }
    );
    send_room(
        &mut kim.ws,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::State {
            room: key.id(),
            epoch: Some(1),
            commits: vec![],
            group_info: Some(b"info after sam joins".to_vec())
        }
    );
}

/// A group's ratchet tree comes in parts before the change that makes
/// it, and goes to a device that joins in parts after the GroupInfo. A
/// change with no whole tree for its epoch is turned away; one whose
/// tree is too large is taken, and the room keeps no tree.
#[tokio::test]
async fn a_groups_tree_comes_in_parts_around_its_change() {
    use hermod_proto::{MAX_TREE, TREE_PART};
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    let tree = |epoch: u64, data: &[u8], more: bool| RoomRequest::Tree {
        room: key.id(),
        epoch,
        data: data.to_vec(),
        more,
    };
    let create = RoomRequest::Create {
        room: key.id(),
        group_info: b"info 0".to_vec(),
        closable: true,
    };
    let commit = |epoch: u64| RoomRequest::Commit {
        room: key.id(),
        epoch,
        commit: b"c".to_vec(),
        group_info: format!("info {}", epoch + 1).into_bytes(),
        dues: Vec::new(),
    };
    let rejected = |event: RoomEvent| match event {
        RoomEvent::Rejected { reason, .. } => reason,
        other => panic!("not turned away: {other:?}"),
    };

    // No tree, half a tree, or another epoch's: turned away.
    send_room_as_is(&mut kim.ws, create.clone()).await;
    assert!(rejected(recv_room(&mut kim.ws).await).contains("tree"));
    send_room_as_is(&mut kim.ws, tree(0, b"half", true)).await;
    send_room_as_is(&mut kim.ws, create.clone()).await;
    assert!(rejected(recv_room(&mut kim.ws).await).contains("tree"));
    send_room_as_is(&mut kim.ws, tree(1, b"later", false)).await;
    send_room_as_is(&mut kim.ws, create.clone()).await;
    assert!(rejected(recv_room(&mut kim.ws).await).contains("tree"));

    // A tree in three parts, the first two whole.
    let whole: Vec<u8> = (0..2 * TREE_PART + 5).map(|n| n as u8).collect();
    let parts: Vec<&[u8]> = whole.chunks(TREE_PART).collect();
    for (n, part) in parts.iter().enumerate() {
        send_room_as_is(&mut kim.ws, tree(0, part, n < 2)).await;
    }
    send_room_as_is(&mut kim.ws, create.clone()).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { epoch: 0, .. }
    ));
    // A device that joins gets the GroupInfo, then the tree in parts.
    let fetch = RoomRequest::Fetch {
        room: key.id(),
        from_epoch: None,
    };
    send_room_as_is(&mut kim.ws, fetch.clone()).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::State { group_info: Some(ref info), epoch: Some(0), .. } if info == b"info 0"
    ));
    let mut got = Vec::new();
    loop {
        match recv_room(&mut kim.ws).await {
            RoomEvent::Tree {
                epoch: 0,
                data,
                more,
                ..
            } => {
                assert!(data.len() <= TREE_PART);
                got.extend(data);
                if !more {
                    break;
                }
            }
            other => panic!("not a part of the tree: {other:?}"),
        }
    }
    assert_eq!(got, whole);

    // A part larger than a part may be drops the tree, as does a tree
    // over the cap: the change is taken all the same, and the room has
    // no tree, which a joiner is given as one empty part.
    send_room_as_is(&mut kim.ws, tree(1, &vec![1; TREE_PART + 1], false)).await;
    send_room_as_is(&mut kim.ws, commit(0)).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { epoch: 1, .. }
    ));
    let part = vec![2; TREE_PART];
    for _ in 0..MAX_TREE / TREE_PART {
        send_room_as_is(&mut kim.ws, tree(2, &part, true)).await;
    }
    send_room_as_is(&mut kim.ws, tree(2, b"one byte too many", false)).await;
    send_room_as_is(&mut kim.ws, commit(1)).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { epoch: 2, .. }
    ));
    send_room_as_is(&mut kim.ws, fetch).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::State { epoch: Some(2), .. }
    ));
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Tree {
            room: key.id(),
            epoch: 2,
            data: Vec::new(),
            more: false,
        }
    );
}

#[tokio::test]
async fn commits_are_rate_limited_per_account() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    send_room(
        &mut kim.ws,
        RoomRequest::Create {
            room: key.id(),
            group_info: b"info".to_vec(),
            closable: true,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { epoch: 0, .. }
    ));
    let mut epoch = 0;
    let limited = loop {
        send_room(
            &mut kim.ws,
            RoomRequest::Commit {
                room: key.id(),
                epoch,
                commit: b"c".to_vec(),
                group_info: b"info".to_vec(),
                dues: Vec::new(),
            },
        )
        .await;
        match recv_room(&mut kim.ws).await {
            RoomEvent::Accepted { epoch: next, .. } => epoch = next,
            RoomEvent::Rejected { reason, .. } => break reason,
            other => panic!("unexpected {other:?}"),
        }
        assert!(epoch <= 64, "no limit");
    };
    assert!(limited.contains("Too many"), "{limited}");
    assert_eq!(epoch, 30, "a minute's worth got in");
}

#[tokio::test]
async fn posts_reach_the_room_or_one_connection() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let key = RoomKey::random();
    let kim_sub = kim.open(&key).await;
    let sam_sub = sam.open(&key).await;
    recv_room(&mut kim.ws).await;
    ana.open(&key).await;
    recv_room(&mut kim.ws).await;
    recv_room(&mut sam.ws).await;

    send_room(
        &mut kim.ws,
        RoomRequest::Post {
            room: key.id(),
            to: None,
            data: b"here".to_vec(),
        },
    )
    .await;
    for ws in [&mut sam.ws, &mut ana.ws] {
        assert_eq!(
            recv_room(ws).await,
            RoomEvent::Posted {
                room: key.id(),
                from: kim_sub,
                data: b"here".to_vec()
            }
        );
    }
    send_room(
        &mut kim.ws,
        RoomRequest::Post {
            room: key.id(),
            to: Some(sam_sub),
            data: b"just you".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Posted {
            room: key.id(),
            from: kim_sub,
            data: b"just you".to_vec()
        }
    );
    quiet(&mut ana.ws).await;
    quiet(&mut kim.ws).await;
}

#[tokio::test]
async fn invisible_connections_are_not_shown_but_still_hear() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let key = RoomKey::random();
    let kim_sub = kim.open(&key).await;

    // Sam is invisible: opening the room tells nobody, though Sam is
    // told who else is there.
    send_room(&mut sam.ws, RoomRequest::Visibility { hidden: true }).await;
    let open = sam.open_request(&key, None);
    send_room(&mut sam.ws, open).await;
    let RoomEvent::Opened {
        sub: sam_sub,
        others,
        ..
    } = recv_room(&mut sam.ws).await
    else {
        panic!()
    };
    assert_eq!(others, [kim_sub]);
    quiet(&mut kim.ws).await;
    // Someone opening the room later is not given Sam's number either.
    let open = ana.open_request(&key, None);
    send_room(&mut ana.ws, open).await;
    let RoomEvent::Opened {
        sub: ana_sub,
        others,
        ..
    } = recv_room(&mut ana.ws).await
    else {
        panic!()
    };
    assert_eq!(others, [kim_sub]);
    // Sam, though hidden, hears that Ana came.
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Joined {
            room: key.id(),
            sub: ana_sub
        }
    );
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Joined {
            room: key.id(),
            sub: ana_sub
        }
    );

    // Still in the room: what is posted there reaches Sam...
    send_room(
        &mut kim.ws,
        RoomRequest::Post {
            room: key.id(),
            to: None,
            data: b"here".to_vec(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Posted { from, .. } if from == kim_sub
    ));
    recv_room(&mut ana.ws).await;
    // ...and what Sam posts says which connection it came from, for that
    // moment.
    send_room(
        &mut sam.ws,
        RoomRequest::Post {
            room: key.id(),
            to: None,
            data: b"hello".to_vec(),
        },
    )
    .await;
    for ws in [&mut kim.ws, &mut ana.ws] {
        assert!(matches!(
            recv_room(ws).await,
            RoomEvent::Posted { from, .. } if from == sam_sub
        ));
    }

    // Shown again: the room is told Sam came; hidden again, that Sam left.
    send_room(&mut sam.ws, RoomRequest::Visibility { hidden: false }).await;
    for ws in [&mut kim.ws, &mut ana.ws] {
        assert_eq!(
            recv_room(ws).await,
            RoomEvent::Joined {
                room: key.id(),
                sub: sam_sub
            }
        );
    }
    send_room(&mut sam.ws, RoomRequest::Visibility { hidden: true }).await;
    for ws in [&mut kim.ws, &mut ana.ws] {
        assert_eq!(
            recv_room(ws).await,
            RoomEvent::Left {
                room: key.id(),
                sub: sam_sub
            }
        );
    }
    // Leaving or dropping the connection while hidden says nothing.
    send_room(&mut sam.ws, RoomRequest::Leave { room: key.id() }).await;
    quiet(&mut kim.ws).await;
    let sam_sub = sam.open(&key).await;
    drop(sam);
    quiet(&mut kim.ws).await;
    quiet(&mut ana.ws).await;
    // Ana leaving, while shown, is told as ever.
    send_room(&mut ana.ws, RoomRequest::Leave { room: key.id() }).await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Left {
            room: key.id(),
            sub: ana_sub
        }
    );
    assert_ne!(sam_sub, ana_sub);
}

#[tokio::test]
async fn profiles_are_kept_sealed_and_handed_out_with_the_directory() {
    use hermod_e2ee::{Profile, ProfileShare, open_profile};
    let server = start().await;
    let secret = AccountSecret::generate();
    let mut sam = connect(&server.url, "Sam").await;
    send(
        &mut sam.ws,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    wait_for(&mut sam.ws, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;

    // No profile yet.
    let mut kim = connect(&server.url, "Kim").await;
    send_room(
        &mut kim.ws,
        RoomRequest::Directory {
            name: "Sam".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::DirectoryEntry {
            profile: None,
            identity: Some(_),
            ..
        }
    ));

    let share = ProfileShare::generate(1);
    let profile = Profile {
        display_name: "Sam Jones".into(),
        status: "driving to Oslo".into(),
    };
    let sealed = secret
        .seal_profile("sam@example.org", &share, &profile)
        .unwrap();
    send(
        &mut sam.ws,
        ClientMessage::SetProfile {
            data: sealed.clone(),
        },
    )
    .await;
    wait_for(&mut sam.ws, |m| {
        matches!(m, ServerMessage::ProfileSaved).then_some(())
    })
    .await;

    // The directory hands it out as it came; only the key opens it.
    send_room(
        &mut kim.ws,
        RoomRequest::Directory {
            name: "sam".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    let RoomEvent::DirectoryEntry {
        profile: Some(data),
        identity: Some(identity),
        ..
    } = recv_room(&mut kim.ws).await
    else {
        panic!("no profile")
    };
    assert_eq!(data, sealed);
    assert_eq!(
        open_profile("sam@example.org", &identity.identity_key, &share, &data).unwrap(),
        (1, profile)
    );
    // The server never had the name or the message in the clear: what
    // it stores is the sealed bytes, which hold neither.
    let stored = server.db.directory("Sam").await.unwrap().unwrap().profile;
    assert_eq!(stored.as_deref(), Some(sealed.as_slice()));
    for clear in ["Sam Jones", "driving", "Oslo"] {
        assert!(!String::from_utf8_lossy(&sealed).contains(clear));
    }

    // Too large is refused, and what was kept stays.
    send(
        &mut sam.ws,
        ClientMessage::SetProfile {
            data: vec![0; hermod_proto::MAX_PROFILE + 1],
        },
    )
    .await;
    assert!(
        matches!(recv_event(&mut sam.ws).await, ServerMessage::Error { message } if message.contains("too large"))
    );
    let stored = server.db.directory("Sam").await.unwrap().unwrap().profile;
    assert_eq!(stored.as_deref(), Some(sealed.as_slice()));

    // New keys: the old profile, signed with the old ones, goes.
    send(
        &mut sam.ws,
        ClientMessage::SetIdentity {
            identity: AccountSecret::generate().identity_info(),
            replace: true,
            device: None,
            device_list: None,
        },
    )
    .await;
    wait_for(&mut sam.ws, |m| {
        matches!(
            m,
            ServerMessage::IdentityChanged { .. } | ServerMessage::Devices { .. }
        )
        .then_some(())
    })
    .await;
    let stored = server.db.directory("Sam").await.unwrap().unwrap().profile;
    assert_eq!(stored, None);
}

// --- talk -------------------------------------------------------------------

#[tokio::test]
async fn talk_reaches_the_room_one_at_a_time() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let key = RoomKey::random();
    let kim_sub = kim.open(&key).await;
    sam.open(&key).await;
    recv_room(&mut kim.ws).await;
    // Ana is in another room.
    ana.open(&RoomKey::random()).await;

    let stream = kim.talk_start(&key, b"sealed: kim").await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkStarted {
            room: key.id(),
            stream,
            from: kim_sub,
            note: b"sealed: kim".to_vec()
        }
    );
    send_frames(&mut kim.ws, 3, 5).await;
    for seq in 0..3 {
        assert_eq!(
            recv_audio(&mut sam.ws).await,
            AudioDown {
                stream,
                seq,
                payload: vec![5; 20]
            }
        );
    }
    quiet(&mut ana.ws).await;

    // The floor is taken: Sam hears whose turn it is, sealed.
    send_room(
        &mut sam.ws,
        RoomRequest::TalkStart {
            room: key.id(),
            note: b"sealed: sam".to_vec(),
            quality: hermod_proto::moderation::VoiceQuality::High,
            admin: None,
            owner: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Busy {
            room: key.id(),
            note: b"sealed: kim".to_vec()
        }
    );

    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkEnded {
            room: key.id(),
            stream,
            reason: None
        }
    );
    sam.talk_start(&key, b"sealed: sam").await;

    // Talking in a room not opened is refused.
    let elsewhere = RoomKey::random();
    send_room(
        &mut ana.ws,
        RoomRequest::TalkStart {
            room: elsewhere.id(),
            note: vec![],
            quality: hermod_proto::moderation::VoiceQuality::High,
            admin: None,
            owner: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Error { .. }
    ));
}

/// A server's Owners set the highest voice quality. Every connection in
/// a room is told at once, a room opened later says it, and a talk is
/// held to what that quality sends: the server cannot hear the sound,
/// only count it.
#[tokio::test]
async fn a_talk_is_held_to_the_servers_highest_voice_quality() {
    use hermod_proto::moderation::{PacketLength, VoiceQuality};
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    let open = kim.open_request(&key, None);
    send_room(&mut kim.ws, open).await;
    let RoomEvent::Opened {
        quality,
        talk_limit,
        ..
    } = recv_room(&mut kim.ws).await
    else {
        panic!("not opened")
    };
    assert_eq!((quality, talk_limit), (VoiceQuality::High, 60));
    sam.open(&key).await;
    recv_room(&mut kim.ws).await;
    // Each talks once: an account is also held to so many packets a
    // second, whatever is in them.
    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&key).await;
    recv_room(&mut kim.ws).await;
    recv_room(&mut sam.ws).await;

    // At High, a talk at the highest quality gets through whole: 100
    // packets of 165 bytes are two seconds of it.
    kim.talk_start(&key, b"").await;
    recv_room(&mut sam.ws).await;
    send_sound(&mut kim.ws, 100, 165).await;
    for seq in 0..100 {
        assert_eq!(recv_audio(&mut sam.ws).await.seq, seq);
    }
    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;
    recv_room(&mut sam.ws).await;
    recv_room(&mut ana.ws).await;
    recv_room(&mut ana.ws).await;
    ana.ws.audio.clear();

    // The Owner brings it down to Very low: both hear, with the talk
    // time limit that holds in the room.
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                voice_quality: Some(VoiceQuality::VeryLow),
                ..Default::default()
            },
        }),
    )
    .await;
    let limits = RoomEvent::Limits {
        room: key.id(),
        talk_limit: 60,
        quality: VoiceQuality::VeryLow,
        packet_ms: PacketLength::Ms10,
    };
    assert_eq!(recv_room(&mut kim.ws).await, limits);
    assert_eq!(recv_room(&mut sam.ws).await, limits);
    assert_eq!(recv_room(&mut ana.ws).await, limits);
    assert_eq!(
        server.db.setting("voice_quality").await.unwrap().as_deref(),
        Some("very-low")
    );
    // A room opened now says so.
    let other = RoomKey::random();
    let open = sam.open_request(&other, None);
    send_room(&mut sam.ws, open).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Opened {
            quality: VoiceQuality::VeryLow,
            ..
        }
    ));

    // The same talk at the highest quality now: 100 packets at once.
    // Very low's own packets are 60 ms long, 33 in two seconds, so 33
    // get through and the rest is dropped. (Its count of sound would
    // let 41 through: each holds 120 bytes of sound.)
    let most = 2000 / VoiceQuality::VeryLow.packet_ms(Default::default()) as usize;
    assert_eq!(most, 33);
    assert_eq!(
        VoiceQuality::VeryLow.most_sound_a_second() as usize * 2 / 120,
        41
    );
    // A talk that says it goes at High is refused now.
    sam.ask_to_talk(&key, b"", VoiceQuality::High).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { message, .. } if message.contains("above the highest allowed here: very-low")
    ));
    sam.talk_at(&key, b"", VoiceQuality::VeryLow).await;
    recv_room(&mut kim.ws).await;
    recv_room(&mut ana.ws).await;
    // The limit fills again as the packets go: by as many as come to the
    // time the server took over them, which on a busy machine is more
    // than an instant. The end of the talk reaches Kim after them all.
    let sending = std::time::Instant::now();
    send_sound(&mut sam.ws, 100, 165).await;
    send_room(&mut sam.ws, RoomRequest::TalkEnd).await;
    recv_room(&mut kim.ws).await;
    let took = sending.elapsed();
    recv_room(&mut ana.ws).await;
    ana.ws.audio.clear();
    assert!(!kim.ws.pull(Duration::from_millis(300)).await);
    let heard: Vec<u32> = kim
        .ws
        .audio
        .drain(..)
        .map(|frame| AudioDown::decode(&frame).unwrap().seq)
        .collect();
    let refilled = (took.as_secs_f64()
        * f64::from(VoiceQuality::VeryLow.most_packets_a_second(Default::default())))
    .ceil() as usize;
    assert!(
        (most..=most + 3 + refilled).contains(&heard.len()),
        "{} in {took:?}",
        heard.len()
    );
    assert_eq!(heard[..most], (0..most as u32).collect::<Vec<u32>>());

    // A talk at Very low itself is whole: 33 packets of 165 bytes are
    // two seconds of it. (Each carries the packet before it too: 120
    // bytes of sound.)
    ana.talk_at(&key, b"", VoiceQuality::VeryLow).await;
    recv_room(&mut kim.ws).await;
    send_sound(&mut ana.ws, 33, 165).await;
    for seq in 0..33 {
        assert_eq!(recv_audio(&mut kim.ws).await.seq, seq);
    }
}

/// The highest voice quality is a limit on quality, not only on data:
/// where Medium is the highest, a talk that says Standard is refused,
/// whatever its packets, though Standard in 40 ms packets is less data
/// than Medium. A channel's rules set a lower highest the same way.
#[tokio::test]
async fn a_quality_cap_refuses_a_higher_quality_at_any_packet_length() {
    use hermod_proto::moderation::{Policy, QualityRange, VoiceQuality};
    assert!(
        VoiceQuality::Standard.most_sound_a_second() <= VoiceQuality::Medium.most_sound_a_second()
    );
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                voice_quality: Some(VoiceQuality::Medium),
                ..Default::default()
            },
        }),
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Limits { .. }
    ));
    let refused = |event: RoomEvent, most: &str| {
        matches!(event, RoomEvent::Error { request: Some(request), message, .. }
            if request == "talk_start" && message.ends_with(&format!("allowed here: {most}.")))
    };
    for quality in [VoiceQuality::Standard, VoiceQuality::High] {
        kim.ask_to_talk(&key, b"", quality).await;
        assert!(
            refused(recv_room(&mut kim.ws).await, "medium"),
            "{quality:?}"
        );
    }
    kim.talk_at(&key, b"", VoiceQuality::Medium).await;
    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;

    // A channel whose rules allow Low at most.
    let admin = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&channel_room("Hiking"))),
            rules: None,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    let room = channel.id();
    kim.open(&channel).await;
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&Policy {
                room: room.clone(),
                version: 1,
                quality: Some(QualityRange {
                    lowest: VoiceQuality::Minimal,
                    highest: VoiceQuality::Low,
                }),
                ..Policy::default()
            }),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::ChannelChanged { .. }
    ));
    kim.ask_to_talk(&channel, b"", VoiceQuality::Medium).await;
    assert!(refused(recv_room(&mut kim.ws).await, "low"));
    kim.talk_at(&channel, b"", VoiceQuality::Low).await;
}

/// A talk's limit is the account's, kept from one talk to the next and
/// for all its connections. A talk that ends and starts again at once,
/// or goes on from another device, does not get two more seconds'
/// worth through each time.
#[tokio::test]
async fn a_talk_that_starts_again_does_not_start_its_limit_again() {
    use hermod_proto::moderation::VoiceQuality;
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut tablet = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    sam.open(&key).await;
    recv_room(&mut kim.ws).await;
    tablet.open(&key).await;
    recv_room(&mut kim.ws).await;
    recv_room(&mut sam.ws).await;
    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                voice_quality: Some(VoiceQuality::VeryLow),
                ..Default::default()
            },
        }),
    )
    .await;
    for ws in [&mut kim.ws, &mut sam.ws, &mut tablet.ws] {
        assert!(matches!(recv_room(ws).await, RoomEvent::Limits { .. }));
    }
    // Two seconds of Very low's own packets, which are 60 ms long.
    let most = 2000 / VoiceQuality::VeryLow.packet_ms(Default::default()) as usize;
    // What Kim hears of 100 packets of 165 bytes, sent at once.
    async fn heard(kim: &mut Person) -> usize {
        while kim.ws.pull(Duration::from_millis(300)).await {}
        kim.ws.room.clear();
        kim.ws.audio.drain(..).count()
    }
    sam.talk_at(&key, b"", VoiceQuality::VeryLow).await;
    send_sound(&mut sam.ws, 100, 165).await;
    send_room(&mut sam.ws, RoomRequest::TalkEnd).await;
    let first = heard(&mut kim).await;
    assert!((most..=most + 3).contains(&first), "{first}");
    // Again at once, five times over: next to nothing more.
    let mut more = 0;
    for _ in 0..5 {
        sam.talk_at(&key, b"", VoiceQuality::VeryLow).await;
        send_sound(&mut sam.ws, 100, 165).await;
        send_room(&mut sam.ws, RoomRequest::TalkEnd).await;
        more += heard(&mut kim).await;
    }
    assert!(more <= 80, "{more}");
    // And from his other device.
    while tablet.ws.pull(Duration::from_millis(100)).await {}
    tablet.ws.room.clear();
    tablet.talk_at(&key, b"", VoiceQuality::VeryLow).await;
    send_sound(&mut tablet.ws, 100, 165).await;
    let other = heard(&mut kim).await;
    assert!(other <= 16, "{other}");
}

/// A server's Owners set the shortest voice packets. A server starts
/// with 10 ms, and two seconds of a talk at high quality in them get
/// through whole. Held to 20 ms, every connection in a room is told, a
/// room opened later says it, and a talk in shorter packets loses what
/// is past the count, however little is in each: the server cannot see
/// a packet's length, only count packets.
#[tokio::test]
async fn a_talk_is_held_to_the_servers_shortest_voice_packets() {
    use hermod_proto::moderation::{PacketLength, VoiceQuality};
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    let open = kim.open_request(&key, None);
    send_room(&mut kim.ws, open).await;
    let RoomEvent::Opened { packet_ms, .. } = recv_room(&mut kim.ws).await else {
        panic!("not opened")
    };
    assert_eq!(packet_ms, PacketLength::Ms10);
    sam.open(&key).await;
    recv_room(&mut kim.ws).await;
    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&key).await;
    recv_room(&mut kim.ws).await;
    recv_room(&mut sam.ws).await;

    // High quality in 10 ms packets: 200 of 105 bytes are two seconds.
    kim.talk_start(&key, b"").await;
    recv_room(&mut sam.ws).await;
    send_sound(&mut kim.ws, 200, 105).await;
    for seq in 0..200 {
        assert_eq!(recv_audio(&mut sam.ws).await.seq, seq);
    }
    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;
    recv_room(&mut sam.ws).await;
    recv_room(&mut ana.ws).await;
    recv_room(&mut ana.ws).await;
    ana.ws.audio.clear();

    send(
        &mut kim.ws,
        ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                voice_packet_ms: Some(PacketLength::Ms20),
                ..Default::default()
            },
        }),
    )
    .await;
    let limits = RoomEvent::Limits {
        room: key.id(),
        talk_limit: 60,
        quality: VoiceQuality::High,
        packet_ms: PacketLength::Ms20,
    };
    assert_eq!(recv_room(&mut kim.ws).await, limits);
    assert_eq!(recv_room(&mut sam.ws).await, limits);
    assert_eq!(recv_room(&mut ana.ws).await, limits);
    assert_eq!(
        server
            .db
            .setting("voice_packet_ms")
            .await
            .unwrap()
            .as_deref(),
        Some("20")
    );
    let other = RoomKey::random();
    let open = sam.open_request(&other, None);
    send_room(&mut sam.ws, open).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Opened {
            packet_ms: PacketLength::Ms20,
            ..
        }
    ));

    // Standard quality in 10 ms packets, 75 bytes each, is well within
    // the sound high quality may send. Of 200 at once, the 100 that two
    // seconds of 20 ms packets make get through.
    sam.talk_start(&key, b"").await;
    recv_room(&mut kim.ws).await;
    recv_room(&mut ana.ws).await;
    send_sound(&mut sam.ws, 200, 75).await;
    send_room(&mut sam.ws, RoomRequest::TalkEnd).await;
    recv_room(&mut kim.ws).await;
    recv_room(&mut ana.ws).await;
    ana.ws.audio.clear();
    assert!(!kim.ws.pull(Duration::from_millis(300)).await);
    let heard: Vec<u32> = kim
        .ws
        .audio
        .drain(..)
        .map(|frame| AudioDown::decode(&frame).unwrap().seq)
        .collect();
    assert!((100..=130).contains(&heard.len()), "{}", heard.len());
    assert_eq!(heard[..100], (0..100).collect::<Vec<u32>>());

    // High quality in 20 ms packets is whole: 100 of 165 bytes.
    ana.talk_start(&key, b"").await;
    recv_room(&mut kim.ws).await;
    send_sound(&mut ana.ws, 100, 165).await;
    for seq in 0..100 {
        assert_eq!(recv_audio(&mut kim.ws).await.seq, seq);
    }
}

#[tokio::test]
async fn long_turns_are_cut_off() {
    let server = start_with(Config {
        domain: "example.org".into(),
        max_talk: Duration::from_millis(300),
        ..Config::default()
    })
    .await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    sam.open(&key).await;
    recv_room(&mut kim.ws).await;

    let stream = kim.talk_start(&key, b"").await;
    recv_room(&mut sam.ws).await; // talk started
    let ended = RoomEvent::TalkEnded {
        room: key.id(),
        stream,
        reason: Some("talk time limit reached".into()),
    };
    // Both the talker and the listener are told.
    assert_eq!(recv_room(&mut kim.ws).await, ended);
    assert_eq!(recv_room(&mut sam.ws).await, ended);
}

#[tokio::test]
async fn talker_disconnect_frees_the_floor() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    let kim_sub = kim.open(&key).await;
    sam.open(&key).await;
    recv_room(&mut kim.ws).await;

    let stream = kim.talk_start(&key, b"").await;
    recv_room(&mut sam.ws).await; // talk started
    drop(kim);
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkEnded {
            room: key.id(),
            stream,
            reason: None
        }
    );
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Left {
            room: key.id(),
            sub: kim_sub
        }
    );
    sam.talk_start(&key, b"").await;
}

// --- stopping ---------------------------------------------------------------

/// Reads to the end of a connection the server is closing, and gives the
/// close frame's code.
async fn closed_with(ws: &mut Ws) -> Option<u16> {
    let mut code = None;
    while let Ok(Some(Ok(msg))) = tokio::time::timeout(WAIT, ws.inner.next()).await {
        if let Message::Close(frame) = msg {
            code = frame.map(|f| u16::from(f.code));
        }
    }
    code
}

#[tokio::test]
async fn stopping_tells_everyone_ends_turns_and_closes_as_going_away() {
    let db = Db::open_in_memory().await.unwrap();
    for name in ["Kim", "Sam"] {
        db.create_user(name, PASSWORD).await.unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("ws://{addr}/ws");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let config = Config {
        domain: "example.org".into(),
        restart_seconds: 7,
        ..Config::default()
    };
    let served = tokio::spawn(hermod_server::serve_until(
        listener,
        config,
        db.clone(),
        None,
        async {
            let _ = stopped.await;
        },
    ));

    let mut kim = connect(&url, "Kim").await;
    let mut sam = connect(&url, "Sam").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    sam.open(&key).await;
    recv_room(&mut kim.ws).await;
    let stream = kim.talk_start(&key, b"").await;
    recv_room(&mut sam.ws).await; // talk started
    // Someone connected who has not logged in yet.
    let mut early = Ws::connect(&url).await;

    stop.send(()).unwrap();

    // Kim's turn ends for Sam as if Kim had let go, then both hear the
    // server is restarting, and are closed as going away.
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkEnded {
            room: key.id(),
            stream,
            reason: None
        }
    );
    assert_eq!(
        recv_event(&mut sam.ws).await,
        ServerMessage::Restarting { seconds: 7 }
    );
    assert_eq!(
        recv_event(&mut kim.ws).await,
        ServerMessage::Restarting { seconds: 7 }
    );
    assert_eq!(closed_with(&mut sam.ws).await, Some(1001));
    assert_eq!(closed_with(&mut kim.ws).await, Some(1001));
    assert_eq!(closed_with(&mut early).await, Some(1001));

    // The server ends by itself, well within its wait, with the database
    // closed and nothing listening.
    let ended = tokio::time::timeout(hermod_server::STOP_WAIT, served)
        .await
        .expect("the server stopped in time")
        .unwrap();
    assert_eq!(ended.unwrap(), hermod_server::Stopped::Asked);
    assert!(db.find_user("Kim").await.is_err());
    assert!(connect_async(&url).await.is_err());
}

fn planned(m: ServerMessage) -> Option<(u32, Option<String>)> {
    match m {
        ServerMessage::RestartPlanned { seconds, reason } => Some((seconds, reason)),
        _ => None,
    }
}

#[tokio::test]
async fn a_planned_restart_is_told_to_everyone_and_can_be_called_off() {
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    let mut sam = login(&server.url, "Sam").await;

    // Only admins plan restarts.
    send(
        &mut sam,
        ClientMessage::Admin(AdminRequest::PlanRestart {
            seconds: 300,
            reason: None,
        }),
    )
    .await;
    loop {
        if let ServerMessage::Error { message } = recv_event(&mut sam).await {
            assert!(message.contains("Only server staff"), "{message}");
            break;
        }
    }
    // Too soon is refused.
    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::PlanRestart {
            seconds: 2,
            reason: None,
        }),
    )
    .await;
    loop {
        if let ServerMessage::Error { message } = recv_event(&mut kim).await {
            assert!(message.contains("10 seconds"), "{message}");
            break;
        }
    }

    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::PlanRestart {
            seconds: 300,
            reason: Some(" Updating. ".into()),
        }),
    )
    .await;
    let (seconds, reason) = wait_for(&mut sam, planned).await;
    assert!((298..=300).contains(&seconds), "{seconds}");
    assert_eq!(reason.as_deref(), Some("Updating."));

    // Someone logging in meanwhile hears it with the welcome.
    let (mut ana, _) = login_as(&server.url, "Ana", "ana-device").await;
    let (seconds, _) = wait_for(&mut ana, planned).await;
    assert!((295..=300).contains(&seconds), "{seconds}");

    send(&mut kim, ClientMessage::Admin(AdminRequest::CancelRestart)).await;
    wait_for(&mut sam, |m| {
        matches!(m, ServerMessage::RestartCancelled).then_some(())
    })
    .await;
    wait_for(&mut ana, |m| {
        matches!(m, ServerMessage::RestartCancelled).then_some(())
    })
    .await;
    assert_eq!(
        hermod_server::restart::planned(&server.db).await.unwrap(),
        None
    );
    // Calling off what is not planned says so.
    send(&mut kim, ClientMessage::Admin(AdminRequest::CancelRestart)).await;
    loop {
        if let ServerMessage::Error { message } = recv_event(&mut kim).await {
            assert!(message.contains("No restart"), "{message}");
            break;
        }
    }
}

#[tokio::test]
async fn a_planned_restart_stops_the_server_when_it_comes() {
    let db = Db::open_in_memory().await.unwrap();
    for name in ["Kim", "Sam"] {
        db.create_user(name, PASSWORD).await.unwrap();
    }
    db.set_owner("Kim", true).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ws", listener.local_addr().unwrap());
    let config = Config {
        domain: "example.org".into(),
        restart_seconds: 7,
        ..Config::default()
    };
    let served = tokio::spawn(hermod_server::serve_until(
        listener,
        config,
        db.clone(),
        None,
        std::future::pending(),
    ));
    let mut kim = login(&url, "Kim").await;
    let mut sam = login(&url, "Sam").await;
    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::PlanRestart {
            seconds: 10,
            reason: None,
        }),
    )
    .await;
    wait_for(&mut sam, planned).await;
    // Nothing more until it comes, which is later than a helper waits
    // for one message ([`WAIT`]): the wait for it starts close to it.
    tokio::time::sleep(Duration::from_secs(9)).await;
    // When it comes, the server stops as for any stop, and says why.
    assert_eq!(
        wait_for(&mut sam, |m| match m {
            ServerMessage::Restarting { seconds } => Some(seconds),
            _ => None,
        })
        .await,
        7
    );
    let ended = tokio::time::timeout(Duration::from_secs(20), served)
        .await
        .expect("the server stopped in time")
        .unwrap();
    assert_eq!(ended.unwrap(), hermod_server::Stopped::PlannedRestart);
}

// --- closing rooms and channels ----------------------------------------------------

#[tokio::test]
async fn contact_rooms_close_and_channel_rooms_do_not() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;

    let direct = RoomKey::random();
    kim.open(&direct).await;
    sam.open(&direct).await;
    recv_room(&mut kim.ws).await;
    send_room(
        &mut kim.ws,
        RoomRequest::Create {
            room: direct.id(),
            group_info: vec![1],
            closable: true,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    send_room(&mut sam.ws, RoomRequest::Close { room: direct.id() }).await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Closed { room: direct.id() }
    );
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Closed { room: direct.id() }
    );
    assert_eq!(server.db.room(&direct.id()).await.unwrap(), None);

    // Channels: a name in the directory and a room nobody can close.
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel {
            local: true,
            query: "Hiking".into(),
            name: Some("Hiking".into()),
            created: true,
            invite_only: false,
            problem: None,
        }
    );
    send_room(
        &mut sam.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "hiking".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Channel {
            local: false,
            query: "hiking".into(),
            name: None,
            created: false,
            invite_only: false,
            problem: None,
        }
    );
    send_room(
        &mut sam.ws,
        RoomRequest::ChannelFind {
            reach: None,
            name: "HIKING".into(),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Channel {
            local: true,
            query: "HIKING".into(),
            name: Some("Hiking".into()),
            created: false,
            invite_only: false,
            problem: None,
        }
    );
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    kim.open(&channel).await;
    // Made closable, a channel's room could be wiped by whoever made it.
    send_room(
        &mut kim.ws,
        RoomRequest::Create {
            room: channel.id(),
            group_info: vec![1],
            closable: true,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut kim.ws).await, RoomEvent::Rejected { reason, .. } if reason.contains("cannot be closable"))
    );
    kim.open(&channel).await;
    send_room(
        &mut kim.ws,
        RoomRequest::Create {
            room: channel.id(),
            group_info: vec![1],
            closable: false,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    send_room(&mut kim.ws, RoomRequest::Close { room: channel.id() }).await;
    assert!(
        matches!(recv_room(&mut kim.ws).await, RoomEvent::Error { room: None, request: None, message } if message.contains("cannot be closed"))
    );
    assert!(server.db.room(&channel.id()).await.unwrap().is_some());

    // The refused close has not authorized any reset.
    send_room(
        &mut kim.ws,
        RoomRequest::Fetch {
            room: channel.id(),
            from_epoch: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::State { epoch: Some(0), .. }
    ));
    assert!(
        server
            .db
            .delete_channel("Hiking", "example.org")
            .await
            .unwrap()
    );
    assert!(server.db.room(&channel.id()).await.unwrap().is_none());
}

/// Nobody makes a channel with a reserved name, or one that starts
/// with `-`, and is told why.
#[tokio::test]
async fn a_reserved_channel_name_is_refused_with_a_clear_message() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let admin = ChannelAdmin::local(&server.db).await;
    for (name, told) in [
        ("Admin", "The name Admin is reserved. Choose another name."),
        (
            "Supp0rt",
            "The name Supp0rt is reserved. Choose another name.",
        ),
        (
            "-General",
            "Invalid channel name: name cannot start with -.",
        ),
    ] {
        send_room(
            &mut kim.ws,
            RoomRequest::ChannelCreate {
                federated: false,
                name: name.into(),
                roster: Some(admin.first(&channel_room(name))),
                rules: None,
            },
        )
        .await;
        assert_eq!(
            recv_room(&mut kim.ws).await,
            RoomEvent::Error {
                room: None,
                request: None,
                message: told.into(),
            },
            "{name}"
        );
    }
}

#[tokio::test]
async fn only_the_channel_admins_moderate() {
    use hermod_proto::moderation::Policy;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let admin = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&channel_room("Hiking"))),
            rules: None,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    let room = channel.id();
    kim.open(&channel).await;
    sam.open(&channel).await;
    recv_room(&mut kim.ws).await; // Sam joined

    // Not an admin: nothing happens.
    let eve = ChannelAdmin::generate();
    send_room(
        &mut sam.ws,
        RoomRequest::Kick {
            room: room.clone(),
            action: eve.kick(&room, "sam@example.org"),
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut sam.ws).await, RoomEvent::Error { room: None, request: None, message } if message.contains("Only channel staff"))
    );
    let rules = |version| Policy {
        room: room.clone(),
        version,
        talk_limit: 10,
        ..Policy::default()
    };
    send_room(
        &mut sam.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: eve.sign_policy(&rules(1)),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { .. }
    ));
    // Signed an hour ago, it does not work: a kick is acted on as it
    // is signed.
    send_room(
        &mut sam.ws,
        RoomRequest::Kick {
            room: room.clone(),
            action: admin.act_at(
                &room,
                "sam@example.org",
                ActionKind::Kick,
                hermod_server::history::now() as u64 - 3600,
            ),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { .. }
    ));

    // The admin's rules go to everyone; older ones are refused.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(2)),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::ChannelChanged { talk_limit: 10, .. }
    ));
    recv_room(&mut kim.ws).await;
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(1)),
        },
    )
    .await;
    // An older version gets the channel's current state back, to make the
    // change again on top of.
    match recv_room(&mut kim.ws).await {
        RoomEvent::RulesOutdated {
            room: r,
            state,
            talk_limit,
        } => {
            assert_eq!(r, room);
            assert_eq!(talk_limit, 10);
            let current = state
                .policy
                .and_then(|p| p.open(&[admin.admin()], 1))
                .expect("the current rules, signed");
            assert_eq!(current.version, 2);
        }
        other => panic!("expected RulesOutdated, got {other:?}"),
    }

    // The admin puts Sam out.
    send_room(
        &mut kim.ws,
        RoomRequest::Kick {
            room: room.clone(),
            action: admin.kick(&room, "sam@example.org"),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Kicked { .. }
    ));
}

#[tokio::test]
async fn channels_keep_banned_accounts_out() {
    use hermod_proto::moderation::Policy;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let admin = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&channel_room("Hiking"))),
            rules: None,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    let room = channel.id();

    kim.open(&channel).await;
    ana.open(&channel).await;
    recv_room(&mut kim.ws).await; // Ana joined

    // Ana's phone watches the room for talk (watches are kept for rooms
    // with a group).
    server
        .db
        .create_room(&room, &channel.auth_key(), &[1], &[], false, None)
        .await
        .unwrap()
        .unwrap();
    {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use web_push_native::p256;
        use web_push_native::p256::elliptic_curve::sec1::ToSec1Point;
        let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
        let watch = RoomRequest::Watch {
            room: room.clone(),
            watch: "ana-watch".into(),
            endpoint: "https://push.example.org/up/ana".into(),
            p256dh: URL_SAFE_NO_PAD.encode(secret.public_key().to_sec1_point(false).as_bytes()),
            auth: URL_SAFE_NO_PAD.encode([9u8; 16]),
        };
        send_room(&mut ana.ws, watch).await;
    }
    let watched = async {
        while server.db.watches(&room).await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), watched)
        .await
        .expect("the watch was not kept");

    // Banned, Ana is put out at once and cannot come back.
    let rules = |version, banned: &[&str]| Policy {
        room: room.clone(),
        version,
        banned: banned.iter().map(|b| b.to_string()).collect(),
        ..Policy::default()
    };
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(1, &["ANA@example.org"])),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::ChannelChanged { .. }
    ));
    assert_eq!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Banned {
            room: room.clone(),
            state: None
        }
    );
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::ChannelChanged { .. }
    ));
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Left { .. }
    ));
    // Her phone is not woken about the room any more.
    assert!(server.db.watches(&room).await.unwrap().is_empty());
    let open = ana.open_request(&channel, None);
    send_room(&mut ana.ws, open).await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Banned { room: r, state: Some(_) } if r == room
    ));
    // Nor can she talk or commit there.
    send_room(
        &mut ana.ws,
        RoomRequest::TalkStart {
            room: room.clone(),
            note: vec![1],
            quality: hermod_proto::moderation::VoiceQuality::High,
            admin: None,
            owner: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Error { .. }
    ));

    // Kim makes Sam's key an admin too, and then Sam's key takes Kim's
    // off: each a new roster, with the rules signed again under it. The
    // ban holds through both.
    let next = ChannelAdmin::generate();
    let (_, stored) = server.db.channel_by_room(&room).await.unwrap().unwrap();
    let at = stored.unwrap().admins(None).unwrap().next().unwrap();
    let both = admin.0.sign_roster(&at.roster(vec![
        admin.admin(),
        hermod_proto::moderation::Admin {
            level: hermod_proto::moderation::Level::Admin,
            ..next.admin()
        },
    ]));
    let banned = rules(2, &["ANA@example.org"]);
    // Someone who is no admin cannot change the roster, nor can the rules
    // that come with it be signed by anyone but an admin of the new one.
    let eve = ChannelAdmin::generate();
    send_room(
        &mut kim.ws,
        RoomRequest::SetAdmins {
            room: room.clone(),
            roster: eve.0.sign_roster(&at.roster(vec![eve.admin()])),
            policy: eve.sign_policy_under(&banned, 2),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::RulesOutdated { .. }
    ));
    send_room(
        &mut kim.ws,
        RoomRequest::SetAdmins {
            room: room.clone(),
            roster: both.clone(),
            policy: eve.sign_policy_under(&banned, 2),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Error { .. }
    ));
    let change = RoomRequest::SetAdmins {
        room: room.clone(),
        roster: both,
        policy: admin.sign_policy_under(&banned, 2),
    };
    send_room(&mut kim.ws, change.clone()).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::ChannelChanged { .. }
    ));
    // The same roster again is for a place in the chain already taken.
    send_room(&mut kim.ws, change).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::RulesOutdated { .. }
    ));
    // Rules signed under the roster before no longer count.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy_under(&rules(3, &[]), 1),
        },
    )
    .await;
    // The admin is sent the channel's state, to make the change again.
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::RulesOutdated { .. }
    ));
    let (_, stored) = server.db.channel_by_room(&room).await.unwrap().unwrap();
    let at = stored.unwrap().admins(None).unwrap().next().unwrap();
    send_room(
        &mut kim.ws,
        RoomRequest::SetAdmins {
            room: room.clone(),
            roster: admin.0.sign_roster(&at.roster(vec![admin.admin()])),
            policy: admin.sign_policy_under(&rules(3, &["ANA@example.org"]), 3),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::ChannelChanged { .. }
    ));
    let (_, stored) = server.db.channel_by_room(&room).await.unwrap().unwrap();
    assert_eq!(admins_of(&stored.unwrap()), [admin.public()]);
    // The admin taken off can do nothing more: not kick, not set rules.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: next.sign_policy_under(&rules(4, &[]), 3),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Error { .. }
    ));
    let open = ana.open_request(&channel, None);
    send_room(&mut ana.ws, open).await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Banned { room: r, state: Some(_) } if r == room
    ));

    // Unbanned, Ana is back in.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy_under(&rules(4, &[]), 3),
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    ana.open(&channel).await;
    recv_room(&mut kim.ws).await; // Ana joined
}

// --- push -----------------------------------------------------------------

type Pushed = tokio::sync::mpsc::UnboundedReceiver<(axum::http::HeaderMap, Vec<u8>)>;

async fn push_service() -> (String, Pushed) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/up/{id}",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send((headers, body.to_vec()));
                    axum::http::StatusCode::CREATED
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/up/kim", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, rx)
}

async fn next_push(pushed: &mut Pushed) -> (axum::http::HeaderMap, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(5), pushed.recv())
        .await
        .expect("no push arrived")
        .unwrap()
}

#[tokio::test]
async fn sleeping_devices_get_encrypted_push() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use web_push_native::p256;
    use web_push_native::p256::elliptic_curve::sec1::ToSec1Point;

    let server = start_with(Config {
        domain: "example.org".into(),
        push_allow_local: true,
        ..Config::default()
    })
    .await;
    let (endpoint, mut pushed) = push_service().await;
    let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
    let p256dh = URL_SAFE_NO_PAD.encode(secret.public_key().to_sec1_point(false).as_bytes());
    let auth = [9u8; 16];
    let auth_b64 = URL_SAFE_NO_PAD.encode(auth);

    // Kim's phone logs in to stay, subscribes for its inbox, and watches a
    // room; then it goes to sleep.
    let (mut phone, welcome) = first_reply(
        &server.url,
        password_login("Kim", Some("Phone"), Some("kim-phone-01")),
    )
    .await;
    let ServerMessage::Welcome {
        push_key: Some(vapid),
        ..
    } = &welcome
    else {
        panic!("{welcome:?}")
    };
    assert_eq!(
        URL_SAFE_NO_PAD.decode(vapid).unwrap().len(),
        65,
        "uncompressed P-256 key"
    );
    let subscribe = ClientMessage::PushSubscribe {
        endpoint: endpoint.clone(),
        p256dh: p256dh.clone(),
        auth: auth_b64.clone(),
    };
    // Taken without a word; a problem would be an error.
    send(&mut phone, subscribe).await;
    let challenge = challenge(&mut phone).await;
    let room = RoomKey::random();
    let open = RoomRequest::Open {
        hub: None,
        at: None,
        room: room.id(),
        auth_key: room.auth_key(),
        proof: room.prove(&challenge),
        // Watched only once open, below: that counts as listening too.
        watch: None,
        accept: None,
        keep: None,
    };
    send_room(&mut phone, open).await;
    recv_room(&mut phone).await;
    // Watches are only kept for rooms that exist.
    let create = RoomRequest::Create {
        room: room.id(),
        group_info: vec![1],
        closable: false,
    };
    send_room(&mut phone, create).await;
    assert!(matches!(
        recv_room(&mut phone).await,
        RoomEvent::Accepted { .. }
    ));
    let watch = RoomRequest::Watch {
        room: room.id(),
        watch: "watch-1".into(),
        endpoint: endpoint.clone(),
        p256dh: p256dh.clone(),
        auth: auth_b64.clone(),
    };
    send_room(&mut phone, watch).await;

    // Without a device token there is nothing to attach inbox push to.
    let mut sam = connect(&server.url, "Sam").await;
    send(
        &mut sam.ws,
        ClientMessage::PushSubscribe {
            endpoint,
            p256dh: "x".into(),
            auth: "y".into(),
        },
    )
    .await;
    assert!(
        matches!(recv_event(&mut sam.ws).await, ServerMessage::Error { message } if message.contains("Stay logged in"))
    );

    // While the phone listens, talk in its room wakes nobody.
    sam.open(&room).await;
    recv_room(&mut phone).await; // Sam joined
    sam.talk_start(&room, b"").await;
    send_room(&mut sam.ws, RoomRequest::TalkEnd).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pushed.recv())
            .await
            .is_err()
    );

    drop(phone);
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Left { .. }
    ));

    // Asleep: talk in the room wakes it, naming only the room.
    sam.talk_start(&room, b"").await;
    let (headers, body) = next_push(&mut pushed).await;
    assert_eq!(headers["content-encoding"], "aes128gcm");
    assert!(
        headers["authorization"]
            .to_str()
            .unwrap()
            .starts_with("vapid t=")
    );
    assert!(
        headers["authorization"]
            .to_str()
            .unwrap()
            .contains(vapid.as_str())
    );
    let plain = web_push_native::decrypt(body, &secret, &auth).unwrap();
    assert_eq!(
        serde_json::from_slice::<PushEvent>(&plain).unwrap(),
        PushEvent::Talk { room: room.id() }
    );

    // Again right away: not pushed twice.
    send_room(&mut sam.ws, RoomRequest::TalkEnd).await;
    sam.talk_start(&room, b"").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pushed.recv())
            .await
            .is_err()
    );

    // A note in the inbox wakes the account's subscribed device.
    send_room(
        &mut sam.ws,
        RoomRequest::Deliver {
            to: "Kim".into(),
            data: inbox_note(b"sealed"),
        },
    )
    .await;
    let (_, body) = next_push(&mut pushed).await;
    let plain = web_push_native::decrypt(body, &secret, &auth).unwrap();
    assert_eq!(
        serde_json::from_slice::<PushEvent>(&plain).unwrap(),
        PushEvent::Inbox
    );
}

// --- echo -----------------------------------------------------------------

async fn echo_start(ws: &mut Ws) -> u32 {
    send(ws, ClientMessage::EchoStart).await;
    match recv_event(ws).await {
        ServerMessage::EchoGranted { stream } => stream,
        other => panic!("expected a grant, got {other:?}"),
    }
}

#[tokio::test]
async fn echo_plays_your_turn_back() {
    let server = start().await;
    let mut kim = login(&server.url, "Kim").await;

    let talked = echo_start(&mut kim).await;
    // Sent as a talker does, 60 ms apart (low data's packets).
    for _ in 0..5 {
        send_frames(&mut kim, 1, 7).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    send(&mut kim, ClientMessage::EchoEnd).await;
    let started = std::time::Instant::now();

    let ServerMessage::EchoStarted { stream } = recv_event(&mut kim).await else {
        panic!("no playback")
    };
    assert_ne!(stream, talked, "playback gets its own stream id");
    for _ in 0..5 {
        assert_eq!(
            recv_audio(&mut kim).await,
            AudioDown {
                stream,
                seq: 0,
                payload: vec![7; 20]
            }
        );
    }
    assert_eq!(
        recv_event(&mut kim).await,
        ServerMessage::EchoEnded {
            stream,
            reason: None
        }
    );
    // Played at the pace it came after a short pause, not dumped all at
    // once: the server cannot tell how long each frame is.
    assert!(started.elapsed() >= Duration::from_millis(400 + 4 * 60 - 20));
}

#[tokio::test]
async fn echo_is_private() {
    let server = start().await;
    let mut kim = login(&server.url, "Kim").await;
    let mut sam = login(&server.url, "Sam").await;

    // Both talk to Echo at once.
    echo_start(&mut kim).await;
    echo_start(&mut sam).await;
    send_frames(&mut kim, 2, 1).await;
    send_frames(&mut sam, 2, 2).await;
    send(&mut kim, ClientMessage::EchoEnd).await;
    send(&mut sam, ClientMessage::EchoEnd).await;

    for (ws, fill) in [(&mut kim, 1u8), (&mut sam, 2u8)] {
        assert!(matches!(
            recv_event(ws).await,
            ServerMessage::EchoStarted { .. }
        ));
        assert_eq!(recv_audio(ws).await.payload, vec![fill; 20]);
        assert_eq!(recv_audio(ws).await.payload, vec![fill; 20]);
        assert!(matches!(
            recv_event(ws).await,
            ServerMessage::EchoEnded { .. }
        ));
    }
}

#[tokio::test]
async fn talking_again_cuts_off_the_echo() {
    let server = start().await;
    let mut kim = login(&server.url, "Kim").await;

    echo_start(&mut kim).await;
    send_frames(&mut kim, 200, 1).await; // four seconds of playback
    send(&mut kim, ClientMessage::EchoEnd).await;
    let ServerMessage::EchoStarted { stream } = recv_event(&mut kim).await else {
        panic!("no playback")
    };
    recv_audio(&mut kim).await;

    send(&mut kim, ClientMessage::EchoStart).await;
    // Skip the few frames already on their way; the playback then ends.
    loop {
        match recv(&mut kim).await {
            ServerMessage::EchoGranted { .. } => continue,
            msg => {
                assert_eq!(
                    msg,
                    ServerMessage::EchoEnded {
                        stream,
                        reason: None
                    }
                );
                break;
            }
        }
    }
}

// --- discovery --------------------------------------------------------------

/// A bare HTTP GET, returning the whole response.
async fn http_get(server: &Server, path: &str, host: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = server
        .url
        .trim_start_matches("ws://")
        .trim_end_matches("/ws");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn discovery_document() {
    let server = start().await;
    let response = http_get(&server, "/.well-known/hermod", "ptt.example.org").await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let doc: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(doc["domain"], "example.org");
    assert_eq!(doc["websocket"], "wss://ptt.example.org/ws");
    assert_eq!(doc["protocol"], PROTOCOL_VERSION);
    assert_eq!(doc["signups"], "closed");
    // These tests serve no web pages: hermod-web's tests cover them.
    assert_eq!(doc["web_login"], false);
}

#[tokio::test]
async fn discovery_points_at_another_host() {
    // Users are kim@example.net; the server lives on hermod.example.net.
    let server = start_with(Config {
        domain: "example.net".into(),
        websocket_url: Some("wss://hermod.example.net/ws".into()),
        ..Config::default()
    })
    .await;
    // Asked through the main domain, as clients do.
    let response = http_get(&server, "/.well-known/hermod", "example.net").await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let doc: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(doc["domain"], "example.net");
    assert_eq!(doc["websocket"], "wss://hermod.example.net/ws");
}

/// Fills a queue that `kim` never reads: asks for its vault (100 KiB) far
/// more often than any budget holds. Returns how many vaults still came
/// through and whether the connection ended within `within`.
async fn stop_reading(kim: &mut Ws, within: Duration) -> (usize, bool) {
    send(
        kim,
        ClientMessage::VaultPut {
            version: 0,
            data: vec![7; 100 * 1024],
        },
    )
    .await;
    loop {
        if let ServerMessage::VaultSaved { .. } = recv(kim).await {
            break;
        }
    }
    // Ask for far more than the budget and the socket's buffers hold, and
    // read none of it.
    const ASKED: usize = 200;
    for _ in 0..ASKED {
        send(kim, ClientMessage::VaultGet).await;
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    // What made it out before the server gave up, then the end.
    let mut vaults = 0;
    let ended = tokio::time::timeout(within, async {
        loop {
            match kim.inner.next().await {
                Some(Ok(Message::Text(t))) => {
                    if let Ok(ServerMessage::Vault { .. }) = ServerMessage::from_json(t.as_str()) {
                        vaults += 1;
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(vaults < ASKED, "every reply was queued: {vaults}");
    (vaults, ended.is_ok())
}

#[tokio::test]
async fn a_client_that_stops_reading_is_let_go() {
    // A small budget, so the test need not queue megabytes. The write
    // timeout is long: running over the budget must end the connection
    // at once, not after a stuck write gives up.
    let server = start_with(Config {
        domain: "example.org".into(),
        send_budget: 512 * 1024,
        write_timeout: Duration::from_secs(60),
        ..Config::default()
    })
    .await;
    let mut kim = login(&server.url, "Kim").await;
    let (_, ended) = stop_reading(&mut kim, Duration::from_secs(10)).await;
    assert!(ended, "the connection stayed open");
}

#[tokio::test]
async fn the_server_wide_send_budget_closes_the_fullest_queue() {
    // Each connection could queue plenty, but all of them together little.
    let server = start_with(Config {
        domain: "example.org".into(),
        send_budget: 64 * 1024 * 1024,
        total_send_budget: 1024 * 1024,
        write_timeout: Duration::from_secs(60),
        ..Config::default()
    })
    .await;
    let mut sam = login(&server.url, "Sam").await;
    let mut kim = login(&server.url, "Kim").await;
    let (_, ended) = stop_reading(&mut kim, Duration::from_secs(10)).await;
    assert!(ended, "the connection stayed open");
    // Everyone else carries on.
    send(&mut sam, ClientMessage::VaultGet).await;
    wait_for(&mut sam, |m| {
        matches!(m, ServerMessage::Vault { .. }).then_some(())
    })
    .await;
}

// --- messages, nudges, stored history --------------------------------------

/// Kim and Sam in a contact conversation whose group exists.
async fn two_in_a_room(server: &Server) -> (Person, Person, RoomKey) {
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    kim.open(&key).await;
    send_room(
        &mut kim.ws,
        RoomRequest::Create {
            room: key.id(),
            group_info: b"group info".to_vec(),
            closable: true,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { .. }
    ));
    sam.open(&key).await;
    recv_room(&mut kim.ws).await; // Sam joined
    (kim, sam, key)
}

#[tokio::test]
async fn nudges_reach_contacts_and_channels_only_from_admins() {
    let server = start().await;
    let (mut kim, mut sam, key) = two_in_a_room(&server).await;
    send_room(
        &mut kim.ws,
        RoomRequest::Nudge {
            room: key.id(),
            data: b"sealed nudge".to_vec(),
            admin: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Nudged { data, .. } if data == b"sealed nudge"
    ));
    quiet(&mut kim.ws).await;
    // Again at once: too soon.
    send_room(
        &mut kim.ws,
        RoomRequest::Nudge {
            room: key.id(),
            data: vec![],
            admin: None,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut kim.ws).await, RoomEvent::Error { room: None, request: None, message } if message.contains("Wait"))
    );
    quiet(&mut sam.ws).await;

    // A channel: only its admins.
    let admin = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&channel_room("Hiking"))),
            rules: None,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    let room = channel.id();
    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&channel).await;
    sam.open(&channel).await;
    recv_room(&mut ana.ws).await; // Sam joined
    send_room(
        &mut sam.ws,
        RoomRequest::Nudge {
            room: room.clone(),
            data: vec![1],
            admin: None,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut sam.ws).await, RoomEvent::Error { room: None, request: None, message } if message.contains("Admins"))
    );
    send_room(
        &mut sam.ws,
        RoomRequest::Nudge {
            room: room.clone(),
            data: vec![2],
            admin: Some(admin.sign_action(&sam.challenge, &room, "nudge")),
        },
    )
    .await;
    assert!(matches!(recv_room(&mut ana.ws).await, RoomEvent::Nudged { data, .. } if data == [2]));
}

#[tokio::test]
async fn read_receipts_reach_the_contact_now_or_later_and_never_a_channel() {
    let server = start().await;
    let (mut kim, mut sam, key) = two_in_a_room(&server).await;
    let room = key.id();
    let seen = |data: &[u8]| RoomRequest::Seen {
        room: room.clone(),
        item: hermod_proto::HistoryItem {
            epoch: 0,
            data: data.to_vec(),
        },
    };
    // Live to the room's others, not back to the sender.
    send_room(&mut sam.ws, seen(b"old")).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Seen { item, .. } if item.data == b"old"
    ));
    send_room(&mut sam.ws, seen(b"new")).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Seen { item, .. } if item.data == b"new"
    ));
    quiet(&mut sam.ws).await;
    // Kept for later: the newest of each account but the asker's.
    send_room(&mut kim.ws, seen(b"kim's")).await;
    recv_room(&mut sam.ws).await;
    send_room(&mut kim.ws, RoomRequest::SeenGet { room: room.clone() }).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Seen { item, .. } if item.data == b"new"
    ));
    quiet(&mut kim.ws).await;
    // Too large.
    send_room(&mut sam.ws, seen(&[0; hermod_proto::MAX_SEEN_ITEM + 1])).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { message, .. } if message.contains("too large")
    ));
    quiet(&mut kim.ws).await;

    // None in a channel.
    let admin = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&channel_room("Hiking"))),
            rules: None,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    sam.open(&channel).await;
    send_room(
        &mut sam.ws,
        RoomRequest::Seen {
            room: channel.id(),
            item: hermod_proto::HistoryItem {
                epoch: 0,
                data: vec![1],
            },
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { message, .. } if message == hermod_proto::SEEN_CONTACTS_ONLY
    ));
}

#[tokio::test]
async fn messages_are_stored_numbered_and_removed() {
    let server = start().await;
    let (mut kim, mut sam, key) = two_in_a_room(&server).await;
    let room = key.id();
    // Kim's device alone knows the token; the server keeps its hash.
    let token = b"kim's deletion token".to_vec();
    let owner = {
        use sha2::Digest;
        sha2::Sha256::digest(&token).to_vec()
    };
    // What goes out live is the MLS message; what is kept is its
    // history item, with the epoch it was sealed in.
    for (epoch, text) in [(3, b"one".as_slice()), (4, b"two")] {
        send_room(
            &mut kim.ws,
            RoomRequest::Message {
                room: room.clone(),
                item: hermod_proto::HistoryItem {
                    epoch,
                    data: [b"item ", text].concat(),
                },
                data: text.to_vec(),
                owner: Some(owner.clone()),
            },
        )
        .await;
    }
    for (seq, text) in [(1, b"one".as_slice()), (2, b"two")] {
        // Live, it names the item kept for it, by the item's hash.
        let kept = hermod_proto::keys::item_hash(&[b"item ", text].concat());
        for ws in [&mut kim.ws, &mut sam.ws] {
            match recv_room(ws).await {
                RoomEvent::Message {
                    seq: got,
                    data,
                    kept: named,
                    ..
                } => {
                    assert_eq!((got, data.as_slice()), (seq, text));
                    assert_eq!(named.as_deref(), Some(kept.as_slice()));
                }
                other => panic!("expected a message, got {other:?}"),
            }
        }
    }
    // Ana joins later and catches up; nothing past what was asked.
    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&key).await;
    send_room(
        &mut ana.ws,
        RoomRequest::History {
            room: room.clone(),
            after: 1,
            limit: 10,
        },
    )
    .await;
    match recv_room(&mut ana.ws).await {
        RoomEvent::History { messages, more, .. } => {
            assert_eq!(messages.len(), 1);
            assert_eq!(
                (
                    messages[0].seq,
                    messages[0].item.epoch,
                    messages[0].item.data.as_slice()
                ),
                (2, 4, b"item two".as_slice())
            );
            assert!(!more);
        }
        other => panic!("expected history, got {other:?}"),
    }
    // Only the sender removes their own: a wrong token does not.
    send_room(
        &mut sam.ws,
        RoomRequest::Remove {
            room: room.clone(),
            seq: 1,
            admin: None,
            token: Some(b"a guess".to_vec()),
        },
    )
    .await;
    assert!(matches!(
        wait_room(&mut sam.ws, |e| !matches!(e, RoomEvent::Joined { .. })).await,
        RoomEvent::Error { .. }
    ));
    send_room(
        &mut kim.ws,
        RoomRequest::Remove {
            room: room.clone(),
            seq: 1,
            admin: None,
            token: Some(token),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Removed {
            room: room.clone(),
            seq: 1
        }
    );

    // Sam keeps no text: nothing is stored from then on, for anyone.
    send_room(
        &mut sam.ws,
        RoomRequest::SetRetention {
            room: room.clone(),
            retention: hermod_proto::Retention {
                text_days: 0,
                ..hermod_proto::Retention::ANY
            },
        },
    )
    .await;
    assert!(matches!(
        wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::RetentionChanged { .. })).await,
        RoomEvent::RetentionChanged { retention, .. } if !retention.keeps_text()
    ));
    send_room(
        &mut kim.ws,
        RoomRequest::Message {
            room: room.clone(),
            item: hermod_proto::HistoryItem {
                epoch: 0,
                data: b"live only".to_vec(),
            },
            data: b"live only".to_vec(),
            owner: None,
        },
    )
    .await;
    assert!(matches!(
        wait_room(&mut sam.ws, |e| matches!(e, RoomEvent::Message { .. })).await,
        RoomEvent::Message { seq: 0, .. }
    ));
    send_room(
        &mut ana.ws,
        RoomRequest::History {
            room,
            after: 0,
            limit: 10,
        },
    )
    .await;
    assert!(matches!(
        wait_room(&mut ana.ws, |e| matches!(e, RoomEvent::History { .. })).await,
        RoomEvent::History { messages, .. } if messages.is_empty()
    ));
}

/// The next room event `pick` matches, skipping others.
async fn wait_room(ws: &mut Ws, pick: impl Fn(&RoomEvent) -> bool) -> RoomEvent {
    loop {
        let event = recv_room(ws).await;
        if pick(&event) {
            return event;
        }
    }
}

#[tokio::test]
async fn turns_are_recorded_for_those_who_miss_them() {
    let server = start().await;
    let (mut kim, mut sam, key) = two_in_a_room(&server).await;
    let room = key.id();
    kim.talk_start(&key, b"sealed talk note").await;
    send_frames(&mut kim.ws, 3, 9).await;
    for _ in 0..3 {
        recv_audio(&mut sam.ws).await;
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;
    let turn = match wait_room(&mut sam.ws, |e| matches!(e, RoomEvent::TurnStored { .. })).await {
        RoomEvent::TurnStored { turn, .. } => turn,
        _ => unreachable!(),
    };
    assert!(turn.millis >= 500);
    wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::TurnStored { .. })).await;

    // A stray key press is not kept.
    kim.talk_start(&key, b"oops").await;
    send_frames(&mut kim.ws, 1, 1).await;
    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;

    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&key).await;
    send_room(
        &mut ana.ws,
        RoomRequest::Missed {
            room: room.clone(),
            after: 0,
        },
    )
    .await;
    match recv_room(&mut ana.ws).await {
        RoomEvent::Missed { turns, .. } => assert_eq!(turns, std::slice::from_ref(&turn)),
        other => panic!("expected missed turns, got {other:?}"),
    }
    send_room(
        &mut ana.ws,
        RoomRequest::FetchTurn {
            room: room.clone(),
            seq: turn.seq,
        },
    )
    .await;
    match recv_room(&mut ana.ws).await {
        RoomEvent::Turn {
            note,
            frames,
            epoch,
            ..
        } => {
            assert_eq!(note, b"sealed talk note");
            assert_eq!(frames, vec![vec![9u8; 20]; 3]);
            assert_eq!(epoch, 0);
        }
        other => panic!("expected the turn, got {other:?}"),
    }
}

#[tokio::test]
async fn announcements_and_the_message_of_the_day_reach_everyone() {
    let server = start_with(Config {
        domain: "example.org".into(),
        motd: Some("Be kind.".into()),
        ..Config::default()
    })
    .await;
    let (_, welcome) = login_as(&server.url, "Sam", "sam-device").await;
    assert!(matches!(welcome, ServerMessage::Welcome { motd: Some(m), .. } if m == "Be kind."));
    server.db.set_admin("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    let mut sam = login(&server.url, "Sam").await;
    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::Announce {
            text: "Maintenance tonight.".into(),
        }),
    )
    .await;
    let got = wait_for(&mut sam, |m| match m {
        ServerMessage::Announcement { text, .. } => Some(text),
        _ => None,
    })
    .await;
    assert_eq!(got, "Maintenance tonight.");
    // Another goes out alone: the first is not sent again with it.
    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::Announce {
            text: "Back soon.".into(),
        }),
    )
    .await;
    while sam.pull(Duration::from_millis(500)).await {}
    let texts: Vec<_> = sam
        .account
        .drain(..)
        .filter_map(|m| match m {
            ServerMessage::Announcement { text, .. } => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(texts, ["Back soon."], "each announcement once");

    // Ana was away: she gets both at login, once.
    let (mut ana, _) = login_as(&server.url, "Ana", "ana-device").await;
    let got = wait_for(&mut ana, |m| match m {
        ServerMessage::Announcement { text, .. } => Some(text),
        _ => None,
    })
    .await;
    assert_eq!(got, "Maintenance tonight.");
    let got = wait_for(&mut ana, |m| match m {
        ServerMessage::Announcement { text, .. } => Some(text),
        _ => None,
    })
    .await;
    assert_eq!(got, "Back soon.");
    drop(ana);
    let (mut ana, _) = login_as(&server.url, "Ana", "ana-device").await;
    while ana.pull(Duration::from_millis(250)).await {}
    assert!(
        !ana.account
            .iter()
            .any(|m| matches!(m, ServerMessage::Announcement { .. })),
        "only once"
    );

    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::SetMotd {
            motd: Some("New rules.".into()),
        }),
    )
    .await;
    let got = wait_for(&mut sam, |m| match m {
        ServerMessage::Motd { motd } => Some(motd),
        _ => None,
    })
    .await;
    assert_eq!(got.as_deref(), Some("New rules."));
    // Not admins: refused.
    send(
        &mut sam,
        ClientMessage::Admin(AdminRequest::Announce { text: "hi".into() }),
    )
    .await;
    assert!(matches!(
        recv_event(&mut sam).await,
        ServerMessage::Error { .. }
    ));
}

// --- invite-only channels and welcome messages ---------------------------

/// The join ticket these tests use for the invite-only channel of
/// `key`: always the same for a room, so every helper that opens a room
/// can send it. [`let_in`] makes it one the server knows.
fn test_ticket(key: &RoomKey) -> hermod_proto::JoinTicket {
    let bytes = hermod_proto::keys::hashed("test ticket", &[key.id().as_bytes()]);
    hermod_proto::JoinTicket::from_text(&hermod_proto::to_b64(&bytes[..16])).unwrap()
}

/// What makes [`test_ticket`] let any number of accounts into the
/// invite-only channel of `key`, sent by one who has it open.
fn let_in_request(key: &RoomKey) -> RoomRequest {
    RoomRequest::CreateTicket {
        room: key.id(),
        hash: test_ticket(key).hash().to_vec(),
        key: test_ticket(key).key(),
        label: None,
        expires_in: None,
        uses: None,
        guest: None,
        listener: false,
        made: 0,
        signature: Vec::new(),
    }
}

/// Makes [`test_ticket`] one that lets people into `key`'s channel, as
/// `member`, who has it open.
async fn let_in(member: &mut Person, key: &RoomKey) {
    send_room(&mut member.ws, let_in_request(key)).await;
    assert!(matches!(
        recv_room(&mut member.ws).await,
        RoomEvent::TicketCreated { .. }
    ));
}

/// As [`let_in`], for a member who is on the channel's staff with the
/// key of `secret`: their ticket counts only signed.
async fn let_in_as(member: &mut Person, key: &RoomKey, secret: &AccountSecret) {
    let request = staff_signed(
        &ChannelAdmin(secret.clone()),
        &member.address(),
        let_in_request(key),
    );
    send_room(&mut member.ws, request).await;
    assert!(matches!(
        recv_room(&mut member.ws).await,
        RoomEvent::TicketCreated { .. }
    ));
}

/// Makes `key`'s room an invite-only channel with `admin`'s key, as Kim.
async fn private_channel(kim: &mut Person, key: &RoomKey, admin: &ChannelAdmin) {
    send_room(
        &mut kim.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: key.id(),
            roster: admin.first(&key.id()),
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::PrivateChannel { room: key.id() }
    );
}

/// Starts the group of a channel's room `key`, which `person` has open.
async fn start_group(person: &mut Person, key: &RoomKey) {
    send_room(
        &mut person.ws,
        RoomRequest::Create {
            room: key.id(),
            group_info: b"group info".to_vec(),
            closable: false,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut person.ws).await,
        RoomEvent::Accepted { epoch: 0, .. }
    ));
}

/// The next room event, which must be an error saying `says`.
async fn error_saying(ws: &mut Ws, says: &str) {
    match recv_room(ws).await {
        RoomEvent::Error { message, .. } if message.contains(says) => {}
        other => panic!("expected an error saying {says:?}, got {other:?}"),
    }
}

/// Like [`error_saying`], for a refusal that names the room and request
/// it answers.
async fn refused(ws: &mut Ws, room: &str, request: &str, says: &str) {
    match recv_room(ws).await {
        RoomEvent::Error {
            room: Some(r),
            request: Some(q),
            message,
        } if r == room && q == request && message.contains(says) => {}
        other => panic!("expected {request} in {room} refused with {says:?}, got {other:?}"),
    }
}

#[tokio::test]
async fn invite_only_channels_are_moderated_but_never_listed() {
    use hermod_proto::moderation::Policy;
    let server = start().await;
    let (mut kim, mut sam, contact) = two_in_a_room(&server).await;
    let admin = ChannelAdmin::local(&server.db).await;

    // A room already in use, by a conversation or a channel, cannot be
    // made one; nor can a room id that is not one, or with a first roster
    // made for another room.
    let other = RoomKey::random();
    for (room, auth_key, roster, says) in [
        (
            contact.id(),
            contact.auth_key(),
            admin.first(&contact.id()),
            "already exists",
        ),
        (
            "not a room".to_string(),
            other.auth_key(),
            admin.first("not a room"),
            "Invalid conversation ID",
        ),
        (
            other.id(),
            other.auth_key(),
            admin.first(&contact.id()),
            "first staff list or rules",
        ),
        (
            other.id(),
            contact.auth_key(),
            admin.first(&other.id()),
            "Invalid conversation ID",
        ),
    ] {
        send_room(
            &mut kim.ws,
            RoomRequest::PrivateChannelCreate {
                auth_key,
                federated: false,
                room,
                roster,
                rules: None,
            },
        )
        .await;
        error_saying(&mut kim.ws, says).await;
    }
    let channel = RoomKey::random();
    let room = channel.id();
    private_channel(&mut kim, &channel, &admin).await;
    send_room(
        &mut sam.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: channel.auth_key(),
            federated: false,
            roster: ChannelAdmin::generate().first(&room),
            rules: None,
            room: room.clone(),
        },
    )
    .await;
    error_saying(&mut sam.ws, "already exists").await;

    // Kept as a channel with no name, listed nowhere.
    let (name, state) = server.db.channel_by_room(&room).await.unwrap().unwrap();
    assert_eq!(name, None);
    assert_eq!(admins_of(&state.unwrap()), [admin.public()]);
    assert!(server.db.list_channels().await.unwrap().is_empty());
    assert_eq!(server.db.count_private_channels().await.unwrap(), 1);
    send_room(
        &mut sam.ws,
        RoomRequest::ChannelFind {
            reach: None,
            name: "".into(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Channel { name: None, .. }
    ));

    // Opened like a contact conversation, but nobody can close it.
    kim.open(&channel).await;
    send_room(
        &mut kim.ws,
        RoomRequest::Create {
            room: room.clone(),
            group_info: vec![1],
            closable: true,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut kim.ws).await, RoomEvent::Rejected { reason, .. } if reason.contains("cannot be closable"))
    );
    kim.open(&channel).await;
    start_group(&mut kim, &channel).await;
    let_in(&mut kim, &channel).await;
    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&channel).await;
    recv_room(&mut kim.ws).await; // Ana joined
    send_room(&mut ana.ws, RoomRequest::Close { room: room.clone() }).await;
    error_saying(&mut ana.ws, "cannot be closed").await;

    // Its rules must say it is invite-only.
    let rules = |version, private, banned: &[&str]| Policy {
        room: room.clone(),
        version,
        private,
        banned: banned.iter().map(|b| b.to_string()).collect(),
        ..Policy::default()
    };
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(1, false, &["ana@example.org"])),
        },
    )
    .await;
    error_saying(&mut kim.ws, "is invite-only").await;

    // Banned, Ana is put out and kept out.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(1, true, &["ana@example.org"])),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::ChannelChanged { .. }
    ));
    assert_eq!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Banned {
            room: room.clone(),
            state: None
        }
    );
    let open = ana.open_request(&channel, None);
    send_room(&mut ana.ws, open).await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Banned { room: r, state: Some(_) } if r == room
    ));
    // Its admins nudge it, as any channel's.
    sam.open(&channel).await;
    send_room(
        &mut sam.ws,
        RoomRequest::Nudge {
            room: room.clone(),
            data: vec![1],
            admin: None,
        },
    )
    .await;
    error_saying(&mut sam.ws, "Admins").await;

    // A channel in the directory cannot say it is invite-only.
    let named = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(named.first(&channel_room("Hiking"))),
            rules: None,
        },
    )
    .await;
    wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::Channel { .. })).await;
    let hiking = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    kim.open(&hiking).await;
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: hiking.id(),
            policy: named.sign_policy(&Policy {
                room: hiking.id(),
                version: 1,
                private: true,
                ..Policy::default()
            }),
        },
    )
    .await;
    error_saying(&mut kim.ws, "not invite-only").await;

    for reach in [hermod_proto::Reach::Local, hermod_proto::Reach::Federated] {
        let lobby = RoomKey::for_channel("Lobby", "example.org", reach);
        for auth_key in [lobby.auth_key(), channel.auth_key(), Vec::new()] {
            send_room(
                &mut kim.ws,
                RoomRequest::PrivateChannelCreate {
                    room: lobby.id(),
                    auth_key,
                    roster: named.first(&lobby.id()),
                    rules: None,
                    federated: false,
                },
            )
            .await;
            error_saying(&mut kim.ws, "Invalid conversation ID").await;
            assert!(
                server
                    .db
                    .channel_by_room(&lobby.id())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
    assert_eq!(server.db.count_private_channels().await.unwrap(), 1);
}

#[tokio::test]
async fn public_creation_leaves_an_open_private_channel_and_its_history_alone() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let lobby = RoomKey::for_channel("Lobby", "example.org", hermod_proto::Reach::Local);
    let private = RoomKey::from_bytes(lobby.to_bytes());
    let early = sam.open_request(&lobby, None);
    send_room(&mut sam.ws, early).await;
    error_saying(&mut sam.ws, "do not have access").await;
    let owner = ChannelAdmin::local(&server.db).await;
    private_channel(&mut sam, &private, &owner).await;
    sam.open(&private).await;
    let_in(&mut sam, &private).await;
    start_group(&mut sam, &private).await;
    server
        .db
        .store_text(&private.id(), None, 1, 0, b"sealed")
        .await
        .unwrap();
    let admin = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Lobby".into(),
            roster: Some(admin.first(&channel_room("Lobby"))),
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    assert!(server.db.room(&private.id()).await.unwrap().is_some());
    assert_eq!(server.db.rooms_with_items().await.unwrap().len(), 1);
    let (name, state) = server
        .db
        .channel_by_room(&private.id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(name, None);
    assert_eq!(admins_of(&state.unwrap()), [owner.public()]);
    let state = open_channel(&mut sam, &lobby).await;
    assert_eq!(admins_of(&state), [admin.public()]);
}
#[tokio::test]
async fn channel_welcome_messages_are_kept_sealed() {
    use hermod_proto::moderation::Policy;
    let server = start().await;
    let (mut kim, mut sam, contact) = two_in_a_room(&server).await;
    let admin = ChannelAdmin::local(&server.db).await;
    let channel = RoomKey::random();
    let room = channel.id();
    let welcome = |epoch, data: &[u8], admin: Option<Vec<u8>>| RoomRequest::SetWelcome {
        room: room.clone(),
        epoch,
        data: data.to_vec(),
        admin,
    };

    // Only a channel has one.
    send_room(
        &mut kim.ws,
        RoomRequest::SetWelcome {
            room: contact.id(),
            epoch: 0,
            data: vec![1],
            admin: None,
        },
    )
    .await;
    error_saying(&mut kim.ws, "Only channels").await;
    send_room(&mut kim.ws, welcome(0, b"hi", None)).await;
    error_saying(&mut kim.ws, "Open the conversation").await;

    private_channel(&mut kim, &channel, &admin).await;
    kim.open(&channel).await;
    let_in(&mut kim, &channel).await;
    start_group(&mut kim, &channel).await;
    sam.open(&channel).await;
    recv_room(&mut kim.ws).await; // Sam joined

    // Rules that pin no welcome message: none is kept, from anyone.
    send_room(&mut sam.ws, welcome(0, b"unasked", None)).await;
    error_saying(&mut sam.ws, "no welcome message").await;
    let rules = |version, welcome: Option<Vec<u8>>| RoomRequest::SetPolicy {
        room: room.clone(),
        policy: admin.sign_policy(&Policy {
            room: room.clone(),
            version,
            private: true,
            welcome,
            ..Policy::default()
        }),
    };
    send_room(&mut kim.ws, rules(1, Some(vec![7; 32]))).await;
    for ws in [&mut kim.ws, &mut sam.ws] {
        wait_room(ws, |e| matches!(e, RoomEvent::ChannelChanged { .. })).await;
    }

    // A copy is taken from any member, and goes to the room.
    send_room(&mut sam.ws, welcome(0, b"sealed 0", None)).await;
    for ws in [&mut kim.ws, &mut sam.ws] {
        assert_eq!(
            recv_room(ws).await,
            RoomEvent::Welcome {
                room: room.clone(),
                epoch: 0,
                data: b"sealed 0".to_vec()
            }
        );
    }
    // The server cannot tell which copy is right, so one sent first does
    // not keep out another: Kim's is taken too. But one each per epoch.
    send_room(&mut sam.ws, welcome(0, b"sam again", None)).await;
    send_room(&mut kim.ws, welcome(0, b"other", None)).await;
    for ws in [&mut kim.ws, &mut sam.ws] {
        assert!(matches!(
            recv_room(ws).await,
            RoomEvent::Welcome { epoch: 0, data, .. } if data == b"other"
        ));
    }
    // Not the room's epoch: refused.
    send_room(&mut kim.ws, welcome(3, b"ahead", None)).await;
    error_saying(&mut kim.ws, "changed while you were sending").await;
    send_room(
        &mut kim.ws,
        welcome(0, &vec![0; hermod_proto::MAX_SEALED_WELCOME + 1], None),
    )
    .await;
    error_saying(&mut kim.ws, "too long").await;
    quiet(&mut sam.ws).await;
    // In the same epoch, an admin's new message is taken, in place of
    // every other copy.
    let signed = admin.sign_action(&sam.challenge, &room, "welcome");
    send_room(&mut sam.ws, welcome(0, b"new", Some(signed))).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Welcome { epoch: 0, data, .. } if data == b"new"
    ));
    recv_room(&mut sam.ws).await;
    assert_eq!(
        server.db.welcomes(&room).await.unwrap(),
        [(0, b"new".to_vec())]
    );

    // The group moves on: the old epoch is stale, a copy for the new one
    // is taken from any member, and the older copies go.
    send_room(
        &mut kim.ws,
        RoomRequest::Commit {
            room: room.clone(),
            epoch: 0,
            commit: vec![1],
            group_info: vec![2],
            dues: Vec::new(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { epoch: 1, .. }
    ));
    recv_room(&mut sam.ws).await; // the commit
    send_room(&mut sam.ws, welcome(0, b"stale", None)).await;
    error_saying(&mut sam.ws, "changed while you were sending").await;
    send_room(&mut sam.ws, welcome(1, b"sealed 1", None)).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Welcome { epoch: 1, .. }
    ));
    recv_room(&mut sam.ws).await;
    assert_eq!(
        server.db.welcomes(&room).await.unwrap(),
        [(1, b"sealed 1".to_vec())]
    );

    // Whoever opens the room next hears every copy right after Opened.
    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&channel).await;
    assert_eq!(
        recv_room(&mut ana.ws).await,
        RoomEvent::Welcome {
            room: room.clone(),
            epoch: 1,
            data: b"sealed 1".to_vec()
        }
    );
    // Only a few copies are kept for an epoch.
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let mut bo = connect(&server.url, "Bo").await;
    bo.open(&channel).await;
    recv_room(&mut bo.ws).await; // the copy kept
    for (who, data) in [
        (&mut ana, b"ana 1"),
        (&mut kim, b"kim 1"),
        (&mut bo, b"bo 1!"),
    ] {
        send_room(&mut who.ws, welcome(1, data, None)).await;
    }
    for ws in [&mut kim.ws, &mut sam.ws, &mut ana.ws, &mut bo.ws] {
        while ws.pull(Duration::from_millis(250)).await {}
        ws.room.clear();
    }
    let kept = server.db.welcomes(&room).await.unwrap();
    assert_eq!(kept.len(), hermod_server::db::MAX_WELCOME_COPIES as usize);
    assert_eq!(kept[0], (1, b"sealed 1".to_vec()), "the first stays");

    // Rules with no welcome message take the kept ones away, and no more
    // are taken.
    send_room(&mut kim.ws, rules(2, None)).await;
    wait_room(&mut kim.ws, |e| {
        matches!(e, RoomEvent::ChannelChanged { .. })
    })
    .await;
    assert!(server.db.welcomes(&room).await.unwrap().is_empty());
    wait_room(&mut sam.ws, |e| {
        matches!(e, RoomEvent::ChannelChanged { .. })
    })
    .await;
    send_room(&mut sam.ws, welcome(1, b"again", None)).await;
    error_saying(&mut sam.ws, "no welcome message").await;
    // Channel deletion retires every copy sealed under the old keys.
    assert!(
        server
            .db
            .add_welcome(&room, 1, b"kept", false)
            .await
            .unwrap()
    );
    assert!(server.db.close_channel(&room).await.unwrap().is_some());
    assert!(server.db.welcomes(&room).await.unwrap().is_empty());
}

// --- moving channels -----------------------------------------------------

/// A request moving the channel in room `from` to `to`, signed by `admin`
/// on the connection with `challenge`, with rules of `version` for the new
/// room.
#[allow(clippy::too_many_arguments)]
fn move_request(
    challenge: &[u8],
    admin: &ChannelAdmin,
    from: &str,
    to: &RoomKey,
    name: Option<&str>,
    version: u64,
    epoch: u64,
    data: &[u8],
) -> RoomRequest {
    use hermod_proto::moderation::Policy;
    RoomRequest::MoveChannel {
        open: false,
        room: from.into(),
        new_room: to.id(),
        auth_key: to.auth_key(),
        name: name.map(Into::into),
        policy: admin.sign_policy(&Policy {
            room: to.id(),
            version,
            private: name.is_none(),
            ..Policy::default()
        }),
        epoch,
        data: data.to_vec(),
        signature: admin.sign_action(challenge, from, &format!("move {}", to.id())),
        version,
        move_signature: admin.sign_move(from, &to.id(), version),
    }
}

/// Opens `key`'s room and returns the channel state it says it has.
async fn open_channel(
    person: &mut Person,
    key: &RoomKey,
) -> hermod_proto::moderation::ChannelState {
    let open = person.open_request(key, None);
    send_room(&mut person.ws, open).await;
    match recv_room(&mut person.ws).await {
        RoomEvent::Opened {
            channel: Some(channel),
            ..
        } => channel,
        other => panic!("expected a channel's room, got {other:?}"),
    }
}

#[tokio::test]
async fn channels_move_to_a_new_key() {
    use hermod_proto::moderation::Policy;
    let server = start().await;
    let (mut kim, mut sam, contact) = two_in_a_room(&server).await;
    let admin = ChannelAdmin::local(&server.db).await;
    let channel = RoomKey::random();
    let room = channel.id();
    private_channel(&mut kim, &channel, &admin).await;
    kim.open(&channel).await;
    let_in(&mut kim, &channel).await;
    start_group(&mut kim, &channel).await;
    sam.open(&channel).await;
    recv_room(&mut kim.ws).await; // Sam joined
    send_room(
        &mut kim.ws,
        RoomRequest::Commit {
            room: room.clone(),
            epoch: 0,
            commit: vec![1],
            group_info: vec![2],
            dues: Vec::new(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { epoch: 1, .. }
    ));
    recv_room(&mut sam.ws).await; // the commit

    let new = RoomKey::random();
    let good = || {
        move_request(
            &kim.challenge,
            &admin,
            &room,
            &new,
            None,
            1,
            1,
            b"sealed note",
        )
    };
    let tweak = |f: &dyn Fn(&mut RoomRequest)| {
        let mut request = good();
        f(&mut request);
        request
    };
    let other = ChannelAdmin::generate();
    let refusals = [
        (
            move_request(&kim.challenge, &other, &room, &new, None, 1, 1, b"x"),
            "not signed by one of the channel's Admins or Owners",
        ),
        (
            tweak(&|r| {
                if let RoomRequest::MoveChannel { signature, .. } = r {
                    *signature = admin.sign_action(&kim.challenge, &room, "move elsewhere");
                }
            }),
            "Only the channel's Admins and Owners can change its key.",
        ),
        (
            move_request(&kim.challenge, &admin, &room, &new, None, 1, 0, b"x"),
            "changed while you were sending",
        ),
        (
            tweak(&|r| {
                if let RoomRequest::MoveChannel { move_signature, .. } = r {
                    *move_signature = admin.sign_move(&room, &RoomKey::random().id(), 1);
                }
            }),
            "move is not signed",
        ),
        (
            tweak(&|r| {
                if let RoomRequest::MoveChannel { version, .. } = r {
                    *version = 2;
                }
            }),
            "move is not signed",
        ),
        (
            tweak(&|r| {
                if let RoomRequest::MoveChannel { auth_key, .. } = r {
                    *auth_key = RoomKey::random().auth_key();
                }
            }),
            "not the new room's",
        ),
        (
            tweak(&|r| {
                if let RoomRequest::MoveChannel { policy, .. } = r {
                    *policy = admin.sign_policy(&Policy {
                        room: room.clone(),
                        version: 1,
                        private: true,
                        ..Policy::default()
                    });
                }
            }),
            "another channel",
        ),
        (
            tweak(&|r| {
                if let RoomRequest::MoveChannel { policy, .. } = r {
                    *policy = other.sign_policy(&Policy {
                        room: new.id(),
                        version: 1,
                        private: true,
                        ..Policy::default()
                    });
                }
            }),
            "not signed",
        ),
        (
            move_request(&kim.challenge, &admin, &room, &new, None, 0, 1, b"x"),
            "older",
        ),
        (
            tweak(&|r| {
                if let RoomRequest::MoveChannel { policy, .. } = r {
                    *policy = admin.sign_policy(&Policy {
                        room: new.id(),
                        version: 1,
                        private: false,
                        ..Policy::default()
                    });
                }
            }),
            "invite-only",
        ),
        (
            move_request(&kim.challenge, &admin, &room, &contact, None, 1, 1, b"x"),
            "already exists",
        ),
        (
            move_request(
                &kim.challenge,
                &admin,
                &room,
                &new,
                None,
                1,
                1,
                &vec![0; hermod_proto::MAX_MOVE_NOTE + 1],
            ),
            "too large",
        ),
    ];
    // Not to the room it is in, whose key Kim has.
    let same = move_request(&kim.challenge, &admin, &room, &channel, None, 1, 1, b"x");
    for (request, says) in refusals.into_iter().chain([(same, "already exists")]) {
        send_room(&mut kim.ws, request).await;
        refused(&mut kim.ws, &room, "move_channel", says).await;
    }
    quiet(&mut sam.ws).await;
    assert!(server.db.moved_room(&room).await.unwrap().is_none());

    // Sam is talking as it moves: the turn ends, and the room hears where
    // the channel went.
    sam.talk_start(&channel, b"note").await;
    recv_room(&mut kim.ws).await; // talk started
    send_room(&mut kim.ws, good()).await;
    let moved = RoomEvent::Moved {
        room: room.clone(),
        new_room: new.id(),
        version: 1,
        signature: admin.sign_move(&room, &new.id(), 1),
        epoch: 1,
        data: b"sealed note".to_vec(),
    };
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkEnded {
            reason: Some(_),
            ..
        }
    ));
    assert_eq!(recv_room(&mut sam.ws).await, moved);
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::TalkEnded { .. }
    ));
    assert_eq!(recv_room(&mut kim.ws).await, moved);

    // The channel answers in the new room, with the new rules and the
    // chain of rosters it had: its admins are who they were.
    assert!(server.db.channel_by_room(&room).await.unwrap().is_none());
    let state = open_channel(&mut kim, &new).await;
    assert_eq!(admins_of(&state), [admin.public()]);
    assert_eq!(state.rosters.len(), 1);
    assert_eq!(state.rules_for(&new.id(), None).unwrap().version, 1);
    assert_eq!(server.db.count_private_channels().await.unwrap(), 1);

    // The old room still opens, says where the channel went, and keeps its
    // commits for those who were away.
    let mut ana = connect(&server.url, "Ana").await;
    ana.open(&channel).await;
    assert_eq!(recv_room(&mut ana.ws).await, moved);
    send_room(
        &mut ana.ws,
        RoomRequest::Fetch {
            room: room.clone(),
            from_epoch: Some(0),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.ws).await,
        RoomEvent::State { epoch: Some(1), commits, .. } if commits.len() == 1
    ));
    recv_room(&mut sam.ws).await; // Ana joined
    recv_room(&mut kim.ws).await;

    // But nothing more happens in it.
    send_room(
        &mut kim.ws,
        RoomRequest::Commit {
            room: room.clone(),
            epoch: 1,
            commit: vec![1],
            group_info: vec![2],
            dues: Vec::new(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Rejected { reason, .. } if reason.contains("moved")
    ));
    assert_eq!(
        server
            .db
            .commit_room(&room, 1, &[1], &[2], &[], None)
            .await
            .unwrap(),
        None
    );
    for request in [
        RoomRequest::TalkStart {
            room: room.clone(),
            note: vec![1],
            quality: hermod_proto::moderation::VoiceQuality::High,
            admin: None,
            owner: None,
        },
        RoomRequest::Message {
            room: room.clone(),
            item: hermod_proto::HistoryItem {
                epoch: 0,
                data: vec![1],
            },
            data: vec![1],
            owner: None,
        },
        RoomRequest::Post {
            room: room.clone(),
            to: None,
            data: vec![1],
        },
        RoomRequest::SetWelcome {
            room: room.clone(),
            epoch: 1,
            data: vec![1],
            admin: None,
        },
    ] {
        send_room(&mut sam.ws, request).await;
        error_saying(&mut sam.ws, "moved").await;
    }
    quiet(&mut kim.ws).await;

    // Kept for a while, then forgotten.
    let now = hermod_server::history::now();
    assert_eq!(server.db.sweep_moved_rooms(now - 86400).await.unwrap(), 0);
    assert_eq!(server.db.sweep_moved_rooms(now + 1).await.unwrap(), 1);
    assert!(server.db.moved_room(&room).await.unwrap().is_none());
    assert!(server.db.room(&room).await.unwrap().is_none());
    assert!(server.db.room_commits(&room, 0).await.unwrap().is_empty());
}

#[tokio::test]
async fn channels_move_between_public_and_invite_only() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let admin = ChannelAdmin::local(&server.db).await;
    let create = |name: &str, admin: &ChannelAdmin| RoomRequest::ChannelCreate {
        federated: false,
        name: name.into(),
        roster: Some(admin.first(&channel_room(name))),
        rules: None,
    };
    let find = |name: &str| RoomRequest::ChannelFind {
        reach: None,
        name: name.into(),
    };
    send_room(&mut kim.ws, create("Hiking", &admin)).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    let hiking = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    kim.open(&hiking).await;
    start_group(&mut kim, &hiking).await;

    // Made invite-only: the name is found no more, and its room says
    // where the channel went.
    let private = RoomKey::random();
    let request = move_request(
        &kim.challenge,
        &admin,
        &hiking.id(),
        &private,
        None,
        1,
        0,
        b"note",
    );
    send_room(&mut kim.ws, request).await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Moved { new_room, .. } if new_room == private.id()
    ));
    send_room(&mut sam.ws, find("Hiking")).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Channel { name: None, .. }
    ));
    assert_eq!(
        server.db.moved_room(&hiking.id()).await.unwrap(),
        Some((
            private.id(),
            0,
            b"note".to_vec(),
            1,
            admin.sign_move(&hiking.id(), &private.id(), 1)
        ))
    );
    assert!(server.db.list_channels().await.unwrap().is_empty());
    assert_eq!(server.db.count_private_channels().await.unwrap(), 1);
    // Nobody can take the name while its old room says where it went.
    send_room(&mut sam.ws, create("Hiking", &ChannelAdmin::generate())).await;
    error_saying(&mut sam.ws, "made invite-only recently").await;

    open_channel(&mut kim, &private).await;
    start_group(&mut kim, &private).await;

    // Made public, it must go to its name's room, and a free name.
    let lobby_admin = ChannelAdmin::local(&server.db).await;
    send_room(&mut sam.ws, create("Lobby", &lobby_admin)).await;
    recv_room(&mut sam.ws).await;
    let lobby = RoomKey::for_channel("Lobby", "example.org", hermod_proto::Reach::Local);
    for (request, says) in [
        (
            move_request(
                &kim.challenge,
                &admin,
                &private.id(),
                &lobby,
                Some("Lobby"),
                2,
                0,
                b"x",
            ),
            "already exists",
        ),
        (
            move_request(
                &kim.challenge,
                &admin,
                &private.id(),
                &RoomKey::random(),
                Some("Lobby"),
                2,
                0,
                b"x",
            ),
            "not the new room's",
        ),
        (
            move_request(
                &kim.challenge,
                &admin,
                &private.id(),
                &lobby,
                None,
                2,
                0,
                b"x",
            ),
            "not the new room's",
        ),
        (
            move_request(
                &kim.challenge,
                &admin,
                &private.id(),
                &hiking,
                Some("Lobby"),
                2,
                0,
                b"x",
            ),
            "its name gives",
        ),
        (
            move_request(
                &kim.challenge,
                &admin,
                &private.id(),
                &hiking,
                Some("Hiking"),
                1,
                0,
                b"x",
            ),
            "older",
        ),
    ] {
        send_room(&mut kim.ws, request).await;
        error_saying(&mut kim.ws, says).await;
    }
    // Another channel that gave up a name holds it for a while.
    let books_admin = ChannelAdmin::local(&server.db).await;
    send_room(&mut sam.ws, create("Books", &books_admin)).await;
    recv_room(&mut sam.ws).await;
    let books = RoomKey::for_channel("Books", "example.org", hermod_proto::Reach::Local);
    sam.open(&books).await;
    start_group(&mut sam, &books).await;
    let request = move_request(
        &sam.challenge,
        &books_admin,
        &books.id(),
        &RoomKey::random(),
        None,
        1,
        0,
        b"x",
    );
    send_room(&mut sam.ws, request).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Moved { .. }
    ));
    let request = move_request(
        &kim.challenge,
        &admin,
        &private.id(),
        &books,
        Some("Books"),
        2,
        0,
        b"x",
    );
    send_room(&mut kim.ws, request).await;
    error_saying(&mut kim.ws, "made invite-only recently").await;

    // Back to its own name: its old room there is forgotten, and those
    // still in it open it again as the channel's.
    let request = move_request(
        &kim.challenge,
        &admin,
        &private.id(),
        &hiking,
        Some("Hiking"),
        2,
        0,
        b"back",
    );
    send_room(&mut kim.ws, request).await;
    assert_eq!(
        wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::Closed { .. })).await,
        RoomEvent::Closed { room: hiking.id() }
    );
    assert!(matches!(
        wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::Moved { .. })).await,
        RoomEvent::Moved { room, new_room, .. } if room == private.id() && new_room == hiking.id()
    ));
    send_room(&mut sam.ws, find("hiking")).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Channel { name: Some(name), .. } if name == "Hiking"
    ));
    assert_eq!(server.db.moved_room(&hiking.id()).await.unwrap(), None);
    assert!(server.db.moved_room(&private.id()).await.unwrap().is_some());
    assert_eq!(server.db.count_private_channels().await.unwrap(), 1); // Books
    let state = open_channel(&mut kim, &hiking).await;
    assert_eq!(state.rules_for(&hiking.id(), None).unwrap().version, 2);

    // Deleting the channel forgets the rooms it moved away from too.
    assert!(
        server
            .db
            .delete_channel("Hiking", "example.org")
            .await
            .unwrap()
    );
    assert_eq!(server.db.moved_room(&private.id()).await.unwrap(), None);
    assert!(server.db.room(&private.id()).await.unwrap().is_none());
}

// --- accounts from the apps ---------------------------------------------

fn signup(name: &str, password: &str, invite: Option<&str>) -> Hello {
    Hello::Signup {
        username: name.into(),
        password: password.into(),
        invite: invite.map(Into::into),
    }
}

/// Where sign-up is closed, a name is said to be taken only to someone
/// who holds a good invitation: anyone else gets the answer for the
/// invitation, the same for a name that is taken and one that is free.
#[tokio::test]
async fn a_closed_server_tells_only_the_invited_that_a_name_is_taken() {
    let server = start().await;
    assert_eq!(server.db.signup_mode().await.unwrap(), SignupMode::Closed);
    let no_invitation = "AAAAAAAAAAAAAAAAAAAAAA";
    let (_, taken) = first_reply(&server.url, signup("Kim", PASSWORD, Some(no_invitation))).await;
    let (_, free) = first_reply(&server.url, signup("Lee", PASSWORD, Some(no_invitation))).await;
    assert_eq!(taken, free);
    assert!(!format!("{taken:?}").contains("taken"), "{taken:?}");
    let invitation = server.db.create_invite(None, 1, 7).await.unwrap();
    let (_, taken) =
        first_reply(&server.url, signup("Kim", PASSWORD, Some(&invitation.code))).await;
    assert!(format!("{taken:?}").contains("is taken"), "{taken:?}");
    // The same for a name that looks like an account's: r and n for
    // the m of Kim, or a Cyrillic letter for the K.
    for name in ["Kirn", "\u{41a}im"] {
        let (_, alike) =
            first_reply(&server.url, signup(name, PASSWORD, Some(no_invitation))).await;
        assert_eq!(alike, free, "{name}");
        let (_, alike) =
            first_reply(&server.url, signup(name, PASSWORD, Some(&invitation.code))).await;
        assert!(
            matches!(&alike, ServerMessage::Error { message }
                if message == "That name looks too much like the name of an account that already exists. Choose another name."),
            "{name}: {alike:?}"
        );
        assert!(server.db.find_user(name).await.unwrap().is_none());
    }
    // The invitation is still good for a name that is free.
    assert!(server.db.invite_valid(&invitation.code).await.unwrap());
}

/// Waits for the server to close a connection, with what it said last.
async fn closed(ws: &mut Ws) -> Vec<ServerMessage> {
    let mut said = Vec::new();
    let done = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.inner.next().await {
                Some(Ok(Message::Text(t))) => {
                    said.push(ServerMessage::from_json(t.as_str()).unwrap());
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(done.is_ok(), "the connection stayed open");
    said
}

async fn set_signups(server: &Server, mode: SignupMode) {
    server.db.set_signup_mode(mode).await.unwrap();
}

#[tokio::test]
async fn sign_up_from_the_app_follows_the_sign_up_setting() {
    let server = start().await;
    // Closed by default.
    let (_, reply) = first_reply(&server.url, signup("Lee", PASSWORD, None)).await;
    assert!(
        matches!(&reply, ServerMessage::Error { message } if message.contains("closed")),
        "{reply:?}"
    );
    assert!(server.db.find_user("Lee").await.unwrap().is_none());

    // Open: in at once, staying logged in.
    set_signups(&server, SignupMode::Open).await;
    let (_, reply) = first_reply(&server.url, signup("Lee", PASSWORD, None)).await;
    let ServerMessage::Welcome {
        name,
        address,
        device_token: Some(token),
        ..
    } = reply
    else {
        panic!("expected a welcome, got {reply:?}")
    };
    assert_eq!(
        (name.as_str(), address.as_str()),
        ("Lee", "Lee@example.org")
    );
    assert!(matches!(
        first_reply(&server.url, token_login(&token, None)).await.1,
        ServerMessage::Welcome { .. }
    ));
    // The same rules as the web form. (How long a password must be, the
    // apps check: the server never sees it.)
    for (name, password, word) in [
        ("lee", PASSWORD, "taken"),
        ("Echo", PASSWORD, "reserved"),
        ("x@other.example", PASSWORD, "another server"),
    ] {
        let (_, reply) = first_reply(&server.url, signup(name, password, None)).await;
        assert!(
            matches!(&reply, ServerMessage::Error { message } if message.contains(word)),
            "{name}: {reply:?}"
        );
    }

    // Approval: made, but waiting, and the connection closes.
    set_signups(&server, SignupMode::Approval).await;
    let (mut ws, reply) = first_reply(&server.url, signup("May", PASSWORD, None)).await;
    assert_eq!(
        reply,
        ServerMessage::SignupPending {
            address: "May@example.org".into()
        }
    );
    closed(&mut ws).await;
    let pending = server.db.pending_signups().await.unwrap();
    assert_eq!(pending[0].name, "May");
    assert_eq!(pending[0].note, "a friend of Kim");
    let (_, reply) = first_reply(&server.url, password_login("May", None, None)).await;
    assert!(matches!(reply, ServerMessage::Error { message } if message.contains("approve")));
}

#[tokio::test]
async fn invitations_let_people_in_once_until_they_expire() {
    let server = start().await;
    server.db.set_admin("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    send(
        &mut kim,
        ClientMessage::Invite {
            request: hermod_proto::InviteRequest::Create {
                uses: None,
                days: None,
            },
        },
    )
    .await;
    let (invite, code, link) = wait_for(&mut kim, |m| match m {
        ServerMessage::InviteCreated { invite, code, link } => Some((invite, code, link)),
        _ => None,
    })
    .await;
    assert_eq!((invite.uses_left, invite.used), (1, 0));
    assert_eq!(invite.by.as_deref(), Some("Kim"));
    let parsed: hermod_proto::InviteLink = link.parse().unwrap();
    assert_eq!(
        (parsed.domain.as_str(), parsed.code.as_str()),
        ("example.org", code.as_str())
    );

    // Only a hash is kept.
    use sha2::Digest;
    let hashes = server.db.invite_hashes().await.unwrap();
    assert_eq!(hashes, vec![sha2::Sha256::digest(code.as_bytes()).to_vec()]);
    assert!(!hashes[0].windows(code.len()).any(|w| w == code.as_bytes()));

    // Sign-ups are closed, but the invitation lets one person in, once.
    let (_, reply) = first_reply(&server.url, signup("Lee", PASSWORD, Some(&code))).await;
    assert!(
        matches!(reply, ServerMessage::Welcome { ref name, .. } if name == "Lee"),
        "{reply:?}"
    );
    let (_, reply) = first_reply(&server.url, signup("Max", PASSWORD, Some(&code))).await;
    assert!(
        matches!(&reply, ServerMessage::Error { message } if message.contains("invite is not valid")),
        "{reply:?}"
    );
    assert!(server.db.find_user("Max").await.unwrap().is_none());

    // A name already taken does not use the invitation up.
    let two = server.db.create_invite(None, 1, 7).await.unwrap();
    let (_, reply) = first_reply(&server.url, signup("Sam", PASSWORD, Some(&two.code))).await;
    assert!(matches!(&reply, ServerMessage::Error { message } if message.contains("taken")));
    // With approval needed, an invitation still lets them in at once.
    set_signups(&server, SignupMode::Approval).await;
    let (_, reply) = first_reply(&server.url, signup("Max", PASSWORD, Some(&two.code))).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");

    // An expired one does nothing.
    let old = server.db.create_invite(None, 5, 0).await.unwrap();
    let (_, reply) = first_reply(&server.url, signup("Ola", PASSWORD, Some(&old.code))).await;
    assert!(matches!(&reply, ServerMessage::Error { message } if message.contains("expired")));
    // A made-up one neither.
    let (_, reply) = first_reply(
        &server.url,
        signup("Ola", PASSWORD, Some("AAAAAAAAAAAAAAAAAAAAAA")),
    )
    .await;
    assert!(matches!(reply, ServerMessage::Error { .. }));
    assert!(server.db.find_user("Ola").await.unwrap().is_none());

    // Used-up and expired invitations are not listed; withdrawn ones go.
    let three = server.db.create_invite(None, 2, 7).await.unwrap();
    send(
        &mut kim,
        ClientMessage::Invite {
            request: hermod_proto::InviteRequest::List,
        },
    )
    .await;
    let listed = wait_for(&mut kim, |m| match m {
        ServerMessage::Invites { invites } => Some(invites),
        _ => None,
    })
    .await;
    assert_eq!(
        listed.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![three.info.id]
    );
    send(
        &mut kim,
        ClientMessage::Invite {
            request: hermod_proto::InviteRequest::Revoke { id: three.info.id },
        },
    )
    .await;
    let listed = wait_for(&mut kim, |m| match m {
        ServerMessage::Invites { invites } => Some(invites),
        _ => None,
    })
    .await;
    assert!(listed.is_empty());
    let (_, reply) = first_reply(&server.url, signup("Ola", PASSWORD, Some(&three.code))).await;
    assert!(matches!(reply, ServerMessage::Error { .. }));
}

async fn invite(ws: &mut Ws, request: hermod_proto::InviteRequest) -> ServerMessage {
    send(ws, ClientMessage::Invite { request }).await;
    loop {
        match recv_event(ws).await {
            ServerMessage::AdminState { .. } => continue,
            other => return other,
        }
    }
}

#[tokio::test]
async fn members_invite_only_if_the_server_lets_them() {
    use hermod_proto::InviteRequest::{Create, List, Revoke};
    let one = || Create {
        uses: None,
        days: None,
    };
    let server = start().await;
    let mut sam = login(&server.url, "Sam").await;
    let reply = invite(&mut sam, one()).await;
    assert!(
        matches!(&reply, ServerMessage::Error { message } if message.contains("Admins")),
        "{reply:?}"
    );

    let mut config = Config {
        domain: "example.org".into(),
        websocket_url: Some("wss://ptt.example.org/ws".into()),
        ..Config::default()
    };
    config.invites.members = true;
    config.invites.per_member = 2;
    let server = start_with(config.clone()).await;
    server.db.set_admin("Kim", true).await.unwrap();
    let mut sam = login(&server.url, "Sam").await;
    let reply = invite(
        &mut sam,
        Create {
            uses: Some(3),
            days: None,
        },
    )
    .await;
    assert!(
        matches!(&reply, ServerMessage::Error { message } if message.contains("one person")),
        "{reply:?}"
    );
    let reply = invite(
        &mut sam,
        Create {
            uses: None,
            days: Some(30),
        },
    )
    .await;
    assert!(
        matches!(&reply, ServerMessage::Error { message } if message.contains("7 days")),
        "{reply:?}"
    );
    let ServerMessage::InviteCreated {
        invite: mine, link, ..
    } = invite(&mut sam, one()).await
    else {
        panic!()
    };
    // The link says where to connect when the config does.
    let parsed: hermod_proto::InviteLink = link.parse().unwrap();
    assert_eq!(parsed.server.as_deref(), Some("wss://ptt.example.org/ws"));
    assert!(matches!(
        invite(&mut sam, one()).await,
        ServerMessage::InviteCreated { .. }
    ));
    let reply = invite(&mut sam, one()).await;
    assert!(
        matches!(&reply, ServerMessage::Error { message } if message.contains("Revoke")),
        "{reply:?}"
    );

    // Admins see and withdraw everyone's; members only their own.
    let mut kim = login(&server.url, "Kim").await;
    let ServerMessage::InviteCreated { invite: kims, .. } = invite(
        &mut kim,
        Create {
            uses: Some(10),
            days: Some(30),
        },
    )
    .await
    else {
        panic!()
    };
    let ServerMessage::Invites { invites } = invite(&mut kim, List).await else {
        panic!()
    };
    assert_eq!(invites.len(), 3);
    let ServerMessage::Invites { invites } = invite(&mut sam, List).await else {
        panic!()
    };
    assert_eq!(invites.len(), 2);
    assert!(invites.iter().all(|i| i.by.as_deref() == Some("Sam")));
    let reply = invite(&mut sam, Revoke { id: kims.id }).await;
    assert!(matches!(reply, ServerMessage::Error { .. }));
    let ServerMessage::Invites { invites } = invite(&mut kim, Revoke { id: mine.id }).await else {
        panic!()
    };
    assert_eq!(invites.len(), 2);

    // The command line makes them too, with no maker.
    let runtime = config;
    let text = hermod_server::accounts::invite_command(
        &server.db,
        &runtime,
        Create {
            uses: Some(2),
            days: None,
        },
    )
    .await
    .unwrap();
    assert!(
        text.contains("hermod://invite?domain=example.org"),
        "{text}"
    );
    let text = hermod_server::accounts::invite_command(&server.db, &runtime, List)
        .await
        .unwrap();
    assert!(
        text.contains("created by the command line") && text.contains("created by Kim"),
        "{text}"
    );
    assert!(
        hermod_server::accounts::invite_command(&server.db, &runtime, Revoke { id: 999 })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn changing_the_password_keeps_this_device_and_logs_out_the_others() {
    // Logged-in connections are checked often, to see this one pass.
    let server = start_with(Config {
        domain: "example.org".into(),
        session_check: Duration::from_millis(100),
        ..Config::default()
    })
    .await;
    let (mut here, reply) = first_reply(
        &server.url,
        password_login("Kim", Some("Laptop"), Some("kim-laptop")),
    )
    .await;
    let ServerMessage::Welcome {
        device_token: Some(old_token),
        ..
    } = reply
    else {
        panic!("{reply:?}")
    };
    let (mut phone, _) = first_reply(
        &server.url,
        password_login("Kim", Some("Phone"), Some("kim-phone")),
    )
    .await;
    let mut other = login(&server.url, "Kim").await;
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();
    let laptop_id = server
        .db
        .devices(kim.id)
        .await
        .unwrap()
        .iter()
        .find(|d| d.label == "Laptop")
        .unwrap()
        .id;

    // As the apps change it: an OPAQUE login with the current password
    // and the new one's registration, together.
    async fn change(ws: &mut Ws, old: &str, new: &str) {
        let (login, login_request) = hermod_opaque::login_start(old).unwrap();
        let (setup, registration) = hermod_opaque::register_start(new).unwrap();
        send(
            ws,
            ClientMessage::ChangePasswordStart {
                login: login_request,
                registration,
            },
        )
        .await;
        let (login_response, registration_response) = wait_for(ws, |m| match m {
            ServerMessage::PasswordChallenge {
                login,
                registration,
            } => Some((login, registration)),
            _ => None,
        })
        .await;
        let finalization = login
            .finish(old, &login_response)
            .unwrap_or_else(|_| vec![0; 64]);
        let record = setup.finish(new, &registration_response).unwrap();
        send(
            ws,
            ClientMessage::ChangePasswordFinish {
                login: finalization,
                record,
            },
        )
        .await;
    }
    change(&mut here, "wrong password", "a new password").await;
    assert!(
        matches!(recv_event(&mut here).await, ServerMessage::Error { message } if message.contains("password is wrong"))
    );
    // The last step alone, with nothing started, is refused.
    send(
        &mut here,
        ClientMessage::ChangePasswordFinish {
            login: vec![0; 64],
            record: vec![0; 64],
        },
    )
    .await;
    assert!(
        matches!(recv_event(&mut here).await, ServerMessage::Error { message } if message.contains("Start again"))
    );

    change(&mut here, PASSWORD, "a new password").await;
    let new_token = wait_for(&mut here, |m| match m {
        ServerMessage::PasswordChanged { device_token } => Some(device_token),
        _ => None,
    })
    .await
    .expect("a new token for this device");
    assert_ne!(new_token, old_token);
    // The others are out, at once.
    assert!(ended(&mut phone).await.contains("password was changed"));
    assert!(ended(&mut other).await.contains("password was changed"));
    // This connection carries on, as the same device.
    send(&mut here, ClientMessage::ListDevices).await;
    let devices = wait_for(&mut here, |m| match m {
        ServerMessage::DeviceList { devices } => Some(devices),
        _ => None,
    })
    .await;
    assert_eq!(devices.len(), 1);
    assert!(devices[0].this_device && devices[0].id == laptop_id && devices[0].name == "Laptop");
    // Even past the server's next checks of logged-in connections.
    tokio::time::sleep(Duration::from_millis(400)).await;
    send(&mut here, ClientMessage::ListDevices).await;
    wait_for(&mut here, |m| {
        matches!(m, ServerMessage::DeviceList { .. }).then_some(())
    })
    .await;

    // Old secrets no longer work; new ones do.
    let (_, reply) = first_reply(&server.url, token_login(&old_token, None)).await;
    assert!(matches!(reply, ServerMessage::Error { .. }));
    let (_, reply) = first_reply(&server.url, password_login("Kim", None, None)).await;
    assert!(matches!(reply, ServerMessage::Error { .. }));
    let (_, reply) = first_reply(&server.url, token_login(&new_token, None)).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");
    let new_login = Hello::Login {
        username: "Kim".into(),
        password: "a new password".into(),
        protocol: PROTOCOL_VERSION,
        device: None,
        key_device: None,
    };
    assert!(matches!(
        first_reply(&server.url, new_login).await.1,
        ServerMessage::Welcome { .. }
    ));
}

#[tokio::test]
async fn devices_are_listed_and_forgotten_from_another() {
    let server = start().await;
    let (mut laptop, _) = first_reply(
        &server.url,
        password_login("Kim", Some("Laptop"), Some("kim-laptop")),
    )
    .await;
    let (mut phone, reply) = first_reply(
        &server.url,
        password_login("Kim", Some("Phone"), Some("kim-phone")),
    )
    .await;
    let ServerMessage::Welcome {
        device_token: Some(phone_token),
        ..
    } = reply
    else {
        panic!()
    };
    send(&mut laptop, ClientMessage::ListDevices).await;
    let devices = wait_for(&mut laptop, |m| match m {
        ServerMessage::DeviceList { devices } => Some(devices),
        _ => None,
    })
    .await;
    assert_eq!(devices.len(), 2);
    // Newest first, and this one marked.
    assert_eq!(devices[0].name, "Phone");
    // Each names its encryption device, for the apps to name a new one
    // on the signed device list by.
    assert_eq!(devices[0].key_device.as_deref(), Some("kim-phone"));
    assert_eq!(devices[1].key_device.as_deref(), Some("kim-laptop"));
    assert!(!devices[0].this_device && devices[1].this_device);

    send(
        &mut laptop,
        ClientMessage::ForgetDevice {
            device: Some(devices[0].id),
        },
    )
    .await;
    let left = wait_for(&mut laptop, |m| match m {
        ServerMessage::DeviceList { devices } => Some(devices),
        _ => None,
    })
    .await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].name, "Laptop");
    let said = closed(&mut phone).await;
    assert!(said.iter().any(|m| matches!(m, ServerMessage::Notice { message } if message.contains("another of your devices"))), "{said:?}");
    let (_, reply) = first_reply(&server.url, token_login(&phone_token, None)).await;
    assert!(matches!(reply, ServerMessage::Error { .. }));
    // Someone else's device, or one gone already, is not found.
    let sam = server.db.find_user("Sam").await.unwrap().unwrap();
    let sams = server
        .db
        .issue_token(sam.id, TokenKind::Device, "Sam's")
        .await
        .unwrap();
    let sams_id = server
        .db
        .use_token(&sams, TokenKind::Device)
        .await
        .unwrap()
        .unwrap()
        .token_id;
    send(
        &mut laptop,
        ClientMessage::ForgetDevice {
            device: Some(sams_id),
        },
    )
    .await;
    assert!(
        matches!(recv_event(&mut laptop).await, ServerMessage::Error { message } if message.contains("already"))
    );
    assert!(
        server
            .db
            .use_token(&sams, TokenKind::Device)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn admins_approve_bots_after_reading_what_they_do() {
    let server = start().await;
    server.db.set_admin("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    admin_state(&mut kim).await;
    let secret = AccountSecret::generate();
    let mut sam = connect(&server.url, "Sam").await;
    send(
        &mut sam.ws,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    wait_for(&mut sam.ws, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;

    // Asking without saying what it does is turned down.
    send(
        &mut sam.ws,
        ClientMessage::BotRequest {
            bot: true,
            about: " ".into(),
        },
    )
    .await;
    assert!(matches!(
        recv_event(&mut sam.ws).await,
        ServerMessage::Error { message } if message.contains("what the bot does")
    ));

    // Asking properly waits for an admin, who reads what it does.
    send(
        &mut sam.ws,
        ClientMessage::BotRequest {
            bot: true,
            about: "A bridge to the weather radio, run by Sam.".into(),
        },
    )
    .await;
    assert_eq!(
        recv_event(&mut sam.ws).await,
        ServerMessage::BotState {
            bot: false,
            pending: true
        }
    );
    let ServerMessage::AdminState { bots, .. } = admin_state(&mut kim).await else {
        unreachable!()
    };
    assert_eq!(bots.len(), 1);
    assert_eq!(bots[0].name, "Sam");
    assert_eq!(bots[0].about, "A bridge to the weather radio, run by Sam.");
    // Not a bot until then.
    send_room(
        &mut kim,
        RoomRequest::Directory {
            name: "Sam".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim).await,
        RoomEvent::DirectoryEntry { bot: false, .. }
    ));

    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::ApproveBot { name: "sam".into() }),
    )
    .await;
    let ServerMessage::AdminState { bots, accounts, .. } = admin_state(&mut kim).await else {
        unreachable!()
    };
    assert!(bots.is_empty());
    assert!(accounts.iter().any(|a| a.name == "Sam" && a.bot));
    assert_eq!(
        recv_event(&mut sam.ws).await,
        ServerMessage::BotState {
            bot: true,
            pending: false
        }
    );
    send_room(
        &mut kim,
        RoomRequest::Directory {
            name: "Sam".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim).await,
        RoomEvent::DirectoryEntry { bot: true, .. }
    ));

    // An admin can take the mark away again.
    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::RejectBot { name: "Sam".into() }),
    )
    .await;
    let ServerMessage::AdminState { accounts, .. } = admin_state(&mut kim).await else {
        unreachable!()
    };
    assert!(accounts.iter().any(|a| a.name == "Sam" && !a.bot));
    assert_eq!(
        recv_event(&mut sam.ws).await,
        ServerMessage::BotState {
            bot: false,
            pending: false
        }
    );
}

// --- server staff and channel tools ---------------------------------------

/// One of a channel's staff at `level`, signing with `key`'s identity key,
/// as the account `name` on the test server.
fn staff(
    key: &ChannelAdmin,
    name: &str,
    level: hermod_proto::moderation::Level,
) -> hermod_proto::moderation::Admin {
    hermod_proto::moderation::Admin {
        address: format!("{name}@example.org"),
        key: key.public(),
        level,
    }
}

/// Makes public channel `name` as `person`, with no staff, and opens it.
async fn plain_channel(person: &mut Person, name: &str) -> RoomKey {
    send_room(
        &mut person.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: name.into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut person.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    let key = RoomKey::for_channel(name, "example.org", hermod_proto::Reach::Local);
    person.open(&key).await;
    key
}

/// Sends an admin request and waits for the error saying `says`.
async fn admin_says_no(ws: &mut Ws, request: AdminRequest, says: &str) {
    send(ws, ClientMessage::Admin(request)).await;
    admin_refused(ws, says).await;
}

/// Sends an admin request that changes something, and waits for the
/// state that follows it.
async fn admin_done(ws: &mut Ws, request: AdminRequest) -> ServerMessage {
    send(ws, ClientMessage::Admin(request)).await;
    admin_state(ws).await
}

/// The server's channels, as staff list them.
async fn server_channels(ws: &mut Ws) -> Vec<hermod_proto::ServerChannel> {
    send(ws, ClientMessage::Admin(AdminRequest::PublicChannels)).await;
    wait_for(ws, |m| match m {
        ServerMessage::ServerChannels { channels } => Some(channels),
        _ => None,
    })
    .await
}

/// Forgets the room events that arrived so far.
async fn drain(ws: &mut Ws) {
    while ws.pull(Duration::from_millis(200)).await {}
    ws.room.clear();
}

/// Waits for a room error saying `says`, skipping other events.
async fn room_error(ws: &mut Ws, says: &str) {
    wait_room(
        ws,
        |e| matches!(e, RoomEvent::Error { message, .. } if message.contains(says)),
    )
    .await;
}

/// The next room event that is not someone joining or leaving.
async fn next_room_news(ws: &mut Ws) -> RoomEvent {
    wait_room(ws, |e| {
        !matches!(e, RoomEvent::Joined { .. } | RoomEvent::Left { .. })
    })
    .await
}

#[tokio::test]
async fn each_server_role_may_do_what_it_needs_and_no_more() {
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    server.db.set_admin("Ana", true).await.unwrap();
    server.db.set_moderator("Sam", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let (mut sam, welcome) = login_as(&server.url, "Sam", "sam-device").await;
    assert!(matches!(
        welcome,
        ServerMessage::Welcome {
            role: Some(ServerRole::Moderator),
            ..
        }
    ));
    // A moderator sees the settings, reports and blocked names, but not
    // the accounts, sign-ups or bot requests.
    match admin_state(&mut sam).await {
        ServerMessage::AdminState {
            accounts, pending, ..
        } => assert!(accounts.is_empty() && pending.is_empty()),
        _ => unreachable!(),
    }
    let mut ana = login(&server.url, "Ana").await;
    match admin_state(&mut ana).await {
        ServerMessage::AdminState { accounts, .. } => {
            assert!(
                accounts
                    .iter()
                    .any(|a| a.name == "Sam" && a.role == Some(ServerRole::Moderator))
            );
            assert!(
                accounts
                    .iter()
                    .any(|a| a.name == "Kim" && a.role == Some(ServerRole::Owner))
            );
        }
        _ => unreachable!(),
    }
    admin_state(&mut kim.ws).await;

    // A moderator lists and closes channels, and deals with reports...
    let club = plain_channel(&mut kim, "Club").await;
    let listed = server_channels(&mut sam).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "Club");
    assert_eq!((listed[0].members, listed[0].online), (1, 1));
    admin_says_no(
        &mut sam,
        AdminRequest::ResolveReport {
            id: "99".into(),
            outcome: hermod_proto::ReportOutcome::Acted,
        },
        "There is no report 99.",
    )
    .await;
    // ...but does not manage accounts, block names or announce.
    for request in [
        AdminRequest::Disable { name: "Ana".into() },
        AdminRequest::BlockName {
            deletion: hermod_proto::binding::Id::fresh(),
            operation: hermod_proto::binding::Id::fresh(),
        },
        AdminRequest::Announce { text: "hi".into() },
    ] {
        admin_says_no(&mut sam, request, "Only server Admins and Owners").await;
    }
    let request = public_action(
        &listed[0],
        hermod_proto::ChannelAction::Delete { confirmed: true },
    );
    send(&mut sam, ClientMessage::Admin(request)).await;
    let deletion = deletion_receipt(&mut sam, "Club").await;
    admin_state(&mut sam).await;
    assert_eq!(
        next_room_news(&mut kim.ws).await,
        RoomEvent::Closed { room: club.id() }
    );

    // An admin blocks names, but does not change the server's settings or
    // staff.
    send(
        &mut ana,
        ClientMessage::Admin(AdminRequest::BlockName {
            deletion,
            operation: hermod_proto::binding::Id::fresh(),
        }),
    )
    .await;
    wait_for(&mut ana, |m| {
        matches!(m, ServerMessage::AdminState { blocked_names, .. } if blocked_names.len()==1 && blocked_names[0].name=="Club")
            .then_some(())
    })
    .await;
    for request in [
        AdminRequest::SetSettings {
            change: SettingsChange {
                talk_seconds: Some(30),
                ..Default::default()
            },
        },
        AdminRequest::SetRole {
            name: "Sam".into(),
            role: None,
        },
    ] {
        admin_says_no(&mut ana, request, "Only server Owners").await;
    }

    // The owner makes the moderator an admin, and back: their apps hear
    // at once. Owners are made on the server, never here.
    admin_done(
        &mut kim.ws,
        AdminRequest::SetRole {
            name: "Sam".into(),
            role: Some(ServerRole::Admin),
        },
    )
    .await;
    wait_for(&mut sam, |m| {
        (m == ServerMessage::AdminChanged {
            role: Some(ServerRole::Admin),
        })
        .then_some(())
    })
    .await;
    match admin_state(&mut sam).await {
        ServerMessage::AdminState { accounts, .. } => assert!(!accounts.is_empty()),
        _ => unreachable!(),
    }
    admin_done(
        &mut kim.ws,
        AdminRequest::SetRole {
            name: "Sam".into(),
            role: None,
        },
    )
    .await;
    wait_for(&mut sam, |m| {
        (m == ServerMessage::AdminChanged { role: None }).then_some(())
    })
    .await;
    admin_says_no(
        &mut kim.ws,
        AdminRequest::SetRole {
            name: "Ana".into(),
            role: Some(ServerRole::Owner),
        },
        "Owners can only be made from the server's command line",
    )
    .await;
    admin_says_no(
        &mut kim.ws,
        AdminRequest::SetRole {
            name: "Kim".into(),
            role: Some(ServerRole::Moderator),
        },
        "is a server Owner",
    )
    .await;
    admin_says_no(&mut sam, AdminRequest::PublicChannels, "Only server staff").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_on_a_channels_staff_acts_on_someone_above_them() {
    use hermod_proto::moderation::Level;
    let server = start().await;
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let (kim_key, sam_key, ana_key) = (
        ChannelAdmin::named(&server.db, "Kim").await,
        ChannelAdmin::generate(),
        ChannelAdmin::generate(),
    );
    let room = channel_room("Levels");
    let team = vec![
        staff(&kim_key, "Kim", Level::Owner),
        staff(&sam_key, "Sam", Level::Moderator),
        staff(&ana_key, "Ana", Level::Admin),
    ];
    let mut kim = connect(&server.url, "Kim").await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Levels".into(),
            roster: Some(kim_key.0.sign_roster(
                &hermod_proto::moderation::NextRoster::first(&room).roster(team.clone()),
            )),
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    let channel = RoomKey::for_channel("Levels", "example.org", hermod_proto::Reach::Local);
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut bo = connect(&server.url, "Bo").await;
    kim.open(&channel).await;
    sam.open(&channel).await;
    ana.open(&channel).await;
    bo.open(&channel).await;

    // The moderator cannot put the owner out, but puts out a member.
    let kick = |by: &ChannelAdmin, who: &str| RoomRequest::Kick {
        room: room.clone(),
        action: by.kick(&room, who),
    };
    send_room(&mut sam.ws, kick(&sam_key, "kim@example.org")).await;
    room_error(&mut sam.ws, "higher role").await;
    // The address is taken as addresses are compared.
    send_room(&mut sam.ws, kick(&sam_key, "bo@example.org")).await;
    assert_eq!(
        next_room_news(&mut bo.ws).await,
        RoomEvent::Kicked { room: room.clone() }
    );

    // Nor take the floor from the owner; the admin takes it from the
    // moderator.
    drain(&mut kim.ws).await;
    kim.talk_start(&channel, b"kim").await;
    let take_over = |by: &ChannelAdmin, challenge: &[u8]| RoomRequest::TalkStart {
        room: room.clone(),
        note: b"over".to_vec(),
        quality: hermod_proto::moderation::VoiceQuality::High,
        admin: Some(by.sign_action(challenge, &room, "talk")),
        owner: None,
    };
    send_room(&mut sam.ws, take_over(&sam_key, &sam.challenge)).await;
    room_error(&mut sam.ws, "higher role").await;
    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;
    wait_room(&mut sam.ws, |e| matches!(e, RoomEvent::TalkEnded { .. })).await;
    drain(&mut sam.ws).await;
    sam.talk_start(&channel, b"sam").await;
    send_room(&mut ana.ws, take_over(&ana_key, &ana.challenge)).await;
    wait_room(&mut ana.ws, |e| matches!(e, RoomEvent::TalkGranted { .. })).await;
    wait_room(&mut sam.ws, |e| {
        matches!(
            e,
            RoomEvent::TalkEnded {
                reason: Some(_),
                ..
            }
        )
    })
    .await;
    send_room(&mut ana.ws, RoomRequest::TalkEnd).await;

    // An admin changes only moderators on the roster.
    let (_, stored) = server.db.channel_by_room(&room).await.unwrap().unwrap();
    let at = stored.unwrap().admins(None).unwrap().next().unwrap();
    let mut more = team.clone();
    more.push(staff(&ChannelAdmin::generate(), "Bo", Level::Admin));
    send_room(
        &mut ana.ws,
        RoomRequest::SetAdmins {
            room: room.clone(),
            roster: ana_key.0.sign_roster(&at.roster(more)),
            policy: ana_key.sign_policy_under(
                &hermod_proto::moderation::Policy {
                    room: room.clone(),
                    version: 1,
                    ..Default::default()
                },
                2,
            ),
        },
    )
    .await;
    room_error(&mut ana.ws, "change its Moderators").await;

    // Only an owner closes the channel; everyone in it is told.
    let mut owner =
        owner::Owner::bind(&server.url, &server.db, "example.org", &kim_key.0, &channel).await;
    send_room(&mut ana.ws, owner.request(&ana_key.0, true)).await;
    room_error(&mut ana.ws, "Owner can delete").await;
    for invalid in [
        owner.request(&ana_key.0, true),
        owner.request(&kim_key.0, false),
    ] {
        assert!(matches!(
            owner.submit(invalid).await,
            ServerMessage::Room {
                event: RoomEvent::Error { .. }
            }
        ));
    }
    let request = owner.request(&kim_key.0, true);
    let answer = owner.submit(request.clone()).await;
    assert!(
        matches!(answer,ServerMessage::Room{event:RoomEvent::Group{ref answer}} if matches!(**answer,hermod_proto::wire::Event::Received{..}))
    );
    assert_eq!(owner.submit(request).await, answer);
    for ws in [&mut kim.ws, &mut sam.ws, &mut ana.ws] {
        wait_room(ws, |e| matches!(e, RoomEvent::Closed { .. })).await;
    }
    assert!(server.db.channel_by_room(&room).await.unwrap().is_none());
}

#[tokio::test]
async fn moderators_cannot_act_on_a_private_room_or_a_stale_public_reference() {
    let server = start().await;
    server.db.set_moderator("Sam", true).await.unwrap();
    let mut sam = login(&server.url, "Sam").await;
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    private_channel(&mut kim, &key, &ChannelAdmin::local(&server.db).await).await;
    server
        .db
        .list_channel(&key.id(), "Garden", "example.org", None)
        .await
        .unwrap()
        .unwrap();
    let club = plain_channel(&mut kim, "Club").await;
    let listed = server_channels(&mut sam).await;
    assert_eq!(listed.len(), 1);
    let json = serde_json::to_string(&listed).unwrap();
    for word in [&key.id(), &club.id(), "Garden", "removed"] {
        assert!(!json.contains(word));
    }
    let delete = |confirmed| {
        public_action(
            &listed[0],
            hermod_proto::ChannelAction::Delete { confirmed },
        )
    };
    admin_says_no(&mut sam, delete(false), "unavailable").await;
    let once = delete(true);
    admin_done(&mut sam, once.clone()).await;
    wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::Closed { .. })).await;
    plain_channel(&mut kim, "Club").await;
    assert_eq!(
        admin_said(&mut sam, once).await,
        "Channel action already applied."
    );
    admin_says_no(&mut sam, delete(true), "unavailable").await;
    assert_ne!(
        server_channels(&mut sam).await[0].reference,
        listed[0].reference
    );
    assert!(
        server
            .db
            .channel_by_room(&key.id())
            .await
            .unwrap()
            .is_some()
    );
}

async fn deletion_receipt(ws: &mut Ws, expected: &str) -> hermod_proto::binding::Id {
    wait_for(ws, |m| match m {
        ServerMessage::PublicDeletion { name, deletion, .. } if name == expected => Some(deletion),
        ServerMessage::Error { message } => panic!("deletion failed {message}"),
        _ => None,
    })
    .await
}

#[tokio::test]
async fn delisting_and_locking_joins_are_independent_and_revision_bound() {
    use hermod_proto::ChannelAction;
    let server = start().await;
    server.db.set_moderator("Ana", true).await.unwrap();
    let mut ana = login(&server.url, "Ana").await;
    admin_state(&mut ana).await;
    let mut sam = connect(&server.url, "Sam").await;
    let club = plain_channel(&mut sam, "Club").await;
    let mut kim = connect(&server.url, "Kim").await;
    assert_eq!(public_list(&mut kim).await, [public("Club")]);
    let original = server_channels(&mut ana).await.remove(0);
    admin_done(
        &mut ana,
        public_action(&original, ChannelAction::Delist { suppressed: true }),
    )
    .await;
    assert!(public_list(&mut kim).await.is_empty());
    let hidden = server_channels(&mut ana).await.remove(0);
    assert!(hidden.delisted && !hidden.joins_locked && hidden.revision > original.revision);
    admin_says_no(
        &mut ana,
        public_action(&original, ChannelAction::LockJoins { locked: true }),
        "unavailable",
    )
    .await;
    admin_done(
        &mut ana,
        public_action(&hidden, ChannelAction::LockJoins { locked: true }),
    )
    .await;
    let locked = server_channels(&mut ana).await.remove(0);
    assert!(locked.delisted && locked.joins_locked && locked.revision > hidden.revision);
    admin_done(
        &mut ana,
        public_action(&locked, ChannelAction::Delist { suppressed: false }),
    )
    .await;
    assert_eq!(public_list(&mut kim).await, [public("Club")]);
    let open = kim.open_request(&club, None);
    send_room(&mut kim.ws, open).await;
    error_saying(&mut kim.ws, "New joins are locked for this channel.").await;
    let listed = server_channels(&mut ana).await.remove(0);
    assert!(!listed.delisted && listed.joins_locked);
    admin_done(
        &mut ana,
        public_action(&listed, ChannelAction::LockJoins { locked: false }),
    )
    .await;
    kim.open(&club).await;
}

#[tokio::test]
async fn blocked_names_cannot_be_made_until_unblocked() {
    let server = start().await;
    server.db.set_admin("Ana", true).await.unwrap();
    let mut ana = login(&server.url, "Ana").await;
    admin_state(&mut ana).await;
    let mut sam = connect(&server.url, "Sam").await;
    use hermod_proto::binding::Id;
    admin_says_no(
        &mut ana,
        AdminRequest::BlockName {
            deletion: Id::fresh(),
            operation: Id::fresh(),
        },
        "unavailable",
    )
    .await;
    let spam = plain_channel(&mut sam, "Spam").await;
    let channels = server_channels(&mut ana).await;
    let action = public_action(
        &channels[0],
        hermod_proto::ChannelAction::Delete { confirmed: true },
    );
    send(&mut ana, ClientMessage::Admin(action)).await;
    let deletion = deletion_receipt(&mut ana, "Spam").await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Closed { room: spam.id() }
    );
    admin_state(&mut ana).await;
    let request = AdminRequest::BlockName {
        deletion,
        operation: Id::fresh(),
    };
    let ServerMessage::AdminState { blocked_names, .. } =
        admin_done(&mut ana, request.clone()).await
    else {
        unreachable!()
    };
    assert_eq!(blocked_names.len(), 1);
    let block = blocked_names[0].block;
    assert_eq!(
        admin_said(&mut ana, request).await,
        "Name action already applied."
    );
    admin_says_no(
        &mut ana,
        AdminRequest::UnblockName {
            block: deletion,
            operation: Id::fresh(),
        },
        "unavailable",
    )
    .await;
    send_room(
        &mut sam.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "SPAM".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    error_saying(&mut sam.ws, "That name cannot be used on this server.").await;
    admin_done(
        &mut ana,
        AdminRequest::UnblockName {
            block,
            operation: Id::fresh(),
        },
    )
    .await;
    plain_channel(&mut sam, "SPAM").await;
}

#[tokio::test]
async fn a_full_channel_takes_no_new_members_not_even_staff() {
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    server.db.set_moderator("Ana", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    admin_state(&mut kim.ws).await;
    admin_done(
        &mut kim.ws,
        AdminRequest::SetSettings {
            change: SettingsChange {
                public_members_per_channel: Some(2),
                ..Default::default()
            },
        },
    )
    .await;
    // Kim leaves each channel she makes, so that what others do in it
    // is not told her connection. She stays one of its members.
    let club = plain_channel(&mut kim, "Club").await;
    send_room(&mut kim.ws, RoomRequest::Leave { room: club.id() }).await;
    let mut sam = connect(&server.url, "Sam").await;
    sam.open(&club).await;
    let mut ana = connect(&server.url, "Ana").await;
    // Full: she is told how many members it has, not let in.
    async fn full(person: &mut Person, key: &RoomKey, members: u32) {
        // Told only to one who holds a ticket, and signs for it.
        if person.secret.is_none() {
            with_identity(person).await;
        }
        let open = person.open_request(key, None);
        send_room(&mut person.ws, open).await;
        assert_eq!(
            recv_room(&mut person.ws).await,
            RoomEvent::ChannelFull {
                room: key.id(),
                members,
                from_server: false,
            }
        );
    }
    full(&mut ana, &club, 2).await;
    // Those counted already come back.
    send_room(&mut sam.ws, RoomRequest::Leave { room: club.id() }).await;
    sam.open(&club).await;
    // Sam leaves the channel for good: his place is free, and Ana
    // takes it. Sam, who is no member now, finds it full.
    async fn members(server: &Server, key: &RoomKey, most: u32) {
        for _ in 0..200 {
            if server.db.member_status(&key.id(), 0).await.unwrap().0 == most {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the channel never had {most} members");
    }
    send_room(
        &mut sam.ws,
        RoomRequest::LeaveChannel {
            room: club.id(),
            leave: None,
        },
    )
    .await;
    members(&server, &club, 1).await;
    ana.open(&club).await;
    send_room(&mut ana.ws, RoomRequest::Leave { room: club.id() }).await;
    full(&mut sam, &club, 2).await;
    // Nobody on the server staff can clear a particular place.
    // Ana leaves for good, freeing a place for Sam.
    send_room(
        &mut ana.ws,
        RoomRequest::LeaveChannel {
            room: club.id(),
            leave: None,
        },
    )
    .await;
    members(&server, &club, 1).await;
    sam.open(&club).await;
    members(&server, &club, 2).await;
    full(&mut ana, &club, 2).await;

    // Invite-only channels have a number of their own: the two public
    // members allowed do not hold for one, and its one does not hold
    // for public channels.
    admin_done(
        &mut kim.ws,
        AdminRequest::SetSettings {
            change: SettingsChange {
                private_members_per_channel: Some(1),
                ..Default::default()
            },
        },
    )
    .await;
    let admin = ChannelAdmin::local(&server.db).await;
    let den = RoomKey::random();
    private_channel(&mut kim, &den, &admin).await;
    kim.open(&den).await;
    let_in(&mut kim, &den).await;
    send_room(&mut kim.ws, RoomRequest::Leave { room: den.id() }).await;
    full(&mut sam, &den, 1).await;
    // How many members it has is told to someone who holds one of its
    // tickets. Its key alone, or a ticket nobody made, gets the answer
    // it gets when there is room.
    for (ticket, why) in [
        (None, hermod_proto::TicketRefusal::Needed),
        (
            Some(hermod_proto::JoinTicket::random()),
            hermod_proto::TicketRefusal::Unknown,
        ),
    ] {
        assert_eq!(
            open_with(&mut sam, &den, ticket.as_ref()).await,
            RoomEvent::TicketRefused {
                room: den.id(),
                why
            }
        );
    }
    let lobby = plain_channel(&mut kim, "Lobby").await;
    send_room(&mut kim.ws, RoomRequest::Leave { room: lobby.id() }).await;
    sam.open(&lobby).await;
    full(&mut ana, &lobby, 2).await;

    // Limits are per public channel. A private one cannot be selected.
    let limit = |c: &hermod_proto::ServerChannel, most| AdminRequest::SetChannelMembers {
        reference: c.reference,
        revision: c.revision,
        operation: operation(),
        most,
    };
    let listed = server_channels(&mut kim.ws).await;
    assert_eq!(listed.len(), 2);
    let club_row = listed.iter().find(|c| c.name == "Club").unwrap();
    admin_done(&mut kim.ws, limit(club_row, Some(1))).await;
    let listed = server_channels(&mut kim.ws).await;
    let most = |name: &str| {
        listed
            .iter()
            .find(|c| c.name == name)
            .map(|c| (c.members, c.members_most))
    };
    assert_eq!(most("Club"), Some((2, Some(1))));
    assert_eq!(most("Lobby"), Some((2, None)));
    assert!(!serde_json::to_string(&listed).unwrap().contains(&den.id()));
    // A lower number puts nobody out: those who are members stay, and
    // nobody new comes in.
    send_room(&mut sam.ws, RoomRequest::Leave { room: club.id() }).await;
    sam.open(&club).await;
    full(&mut ana, &club, 2).await;
    for amount in [Some(3), Some(0), None] {
        let channels = server_channels(&mut kim.ws).await;
        let lobby = channels.iter().find(|c| c.name == "Lobby").unwrap();
        admin_done(&mut kim.ws, limit(lobby, amount)).await;
        let channels = server_channels(&mut kim.ws).await;
        assert_eq!(
            channels
                .iter()
                .find(|c| c.name == "Lobby")
                .unwrap()
                .members_most,
            amount
        );
    }
    let current = server_channels(&mut kim.ws).await;
    let row = &current[0];
    admin_says_no(&mut ana.ws, limit(row, Some(9)), "Only server Admins").await;
    admin_says_no(&mut kim.ws, limit(club_row, Some(9)), "unavailable").await;
    admin_says_no(
        &mut kim.ws,
        limit(row, Some(hermod_proto::MOST_CHANNEL_LIMIT + 1)),
        "unavailable",
    )
    .await;
    assert_eq!(server.db.audit_about("&Club", 10).await.unwrap().len(), 1);
    assert_eq!(server.db.audit_about("&Lobby", 10).await.unwrap().len(), 3);
    assert!(
        server
            .db
            .audit_about(&den.id(), 10)
            .await
            .unwrap()
            .is_empty()
    );
    full(&mut sam, &den, 1).await;
}

/// As a server starts, an invite-only channel has 100 members at most
/// and a public one 1,000.
#[tokio::test]
async fn channels_start_with_a_member_limit_for_each_kind() {
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let state = admin_state(&mut kim.ws).await;
    let ServerMessage::AdminState { settings, .. } = state else {
        panic!("{state:?}");
    };
    let rules = settings.channels;
    assert_eq!((rules.private_members, rules.public_members), (100, 1000));
}

#[tokio::test]
async fn owners_say_who_makes_channels_and_how_many() {
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    admin_state(&mut kim.ws).await;
    let change = |change: SettingsChange| AdminRequest::SetSettings { change };
    admin_done(
        &mut kim.ws,
        change(SettingsChange {
            channels_per_account: Some(1),
            private_channels: Some(hermod_proto::ChannelMakers::Staff),
            ..Default::default()
        }),
    )
    .await;
    let create = |name: &str| RoomRequest::ChannelCreate {
        federated: false,
        name: name.into(),
        roster: None,
        rules: None,
    };
    let mut sam = connect(&server.url, "Sam").await;
    plain_channel(&mut sam, "One").await;
    send_room(&mut sam.ws, create("Two")).await;
    error_saying(
        &mut sam.ws,
        "You have 1 public channels, the most this server allows one account. Deleting one frees a slot.",
    )
    .await;
    // Staff are not limited.
    plain_channel(&mut kim, "Three").await;
    plain_channel(&mut kim, "Four").await;
    // Invite-only channels are for staff alone here.
    let admin = ChannelAdmin::local(&server.db).await;
    let key = RoomKey::random();
    send_room(
        &mut sam.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: key.id(),
            roster: admin.first(&key.id()),
            rules: None,
        },
    )
    .await;
    error_saying(
        &mut sam.ws,
        "Only server staff can create invite-only channels here.",
    )
    .await;
    private_channel(&mut kim, &key, &admin).await;
    // And public ones for nobody.
    admin_done(
        &mut kim.ws,
        change(SettingsChange {
            public_channels: Some(hermod_proto::ChannelMakers::Nobody),
            ..Default::default()
        }),
    )
    .await;
    send_room(&mut kim.ws, create("Five")).await;
    error_saying(
        &mut kim.ws,
        "Nobody can create public channels on this server.",
    )
    .await;
}

/// Log lines written while this test runs, on its thread: the server's
/// tasks run there too.
#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl LogBuf {
    fn capture(&self) -> (tracing::dispatcher::DefaultGuard, tracing::Dispatch) {
        // With just one live dispatcher, tracing-core caches interest
        // using the thread that first hits a callsite. Another test can
        // hit the report event before us with no subscriber. Keep both
        // dispatchers registered so it considers our subscriber too.
        let silent = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let writer = self.clone();
        let guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        (guard, silent)
    }
}

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A report about one of the staff is not shown to them, and is not
/// theirs to resolve or delete. It is for the staff above them, and one
/// about an Owner for another Owner.
#[tokio::test]
async fn a_report_about_one_of_the_staff_is_for_the_staff_above_them() {
    use hermod_proto::ReportOutcome;
    let server = start().await;
    for name in ["Bo", "Cy", "Dee", "Eve"] {
        server.db.create_user(name, PASSWORD).await.unwrap();
    }
    server.db.set_owner("Kim", true).await.unwrap();
    server.db.set_owner("Eve", true).await.unwrap();
    server.db.set_admin("Ana", true).await.unwrap();
    server.db.set_moderator("Sam", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    let mut eve = login(&server.url, "Eve").await;
    let mut ana = login(&server.url, "Ana").await;
    let mut sam = login(&server.url, "Sam").await;
    // Three people report the Moderator, the Admin and an Owner.
    for (reporter, about) in [("Bo", "sam"), ("Cy", "Ana"), ("Dee", "kim")] {
        let mut ws = login(&server.url, reporter).await;
        send(
            &mut ws,
            ClientMessage::Report {
                report: hermod_proto::NewReport {
                    id: uuid::Uuid::now_v7().as_hyphenated().to_string(),
                    about: hermod_proto::ReportAbout::Person {
                        address: format!("{about}@example.org"),
                    },
                    category: hermod_proto::ReportCategory::Harassment,
                    note: "rude".into(),
                    items: Vec::new(),
                    room: None,
                    hub: None,
                    forward: false,
                    forward_with_name: false,
                    forward_note: false,
                },
            },
        )
        .await;
        wait_for(&mut ws, |m| {
            matches!(m, ServerMessage::ReportSent { .. }).then_some(())
        })
        .await;
    }
    let kept = server.db.reports(false).await.unwrap();
    let id_of = |about: &str| {
        kept.iter()
            .find(|k| k.report.about.name().eq_ignore_ascii_case(about))
            .map(|k| k.report.id.clone())
            .unwrap()
    };
    let (about_sam, about_ana, about_kim) = (
        id_of("sam@example.org"),
        id_of("ana@example.org"),
        id_of("kim@example.org"),
    );
    // The queue and notice have the same conflict and rank checks.
    // It says how many times they were told that a report waits.
    async fn sees(ws: &mut Ws, ids: &[&String]) -> usize {
        let mut told = 0;
        wait_for(ws, |m| match m {
            ServerMessage::Notice { message } => {
                told += usize::from(message == "A new report is waiting.");
                None
            }
            ServerMessage::AdminState { reports, .. } => {
                let mut got: Vec<&String> = reports.iter().map(|r| &r.id).collect();
                let mut want = ids.to_vec();
                got.sort();
                want.sort();
                (got == want).then_some(())
            }
            _ => None,
        })
        .await;
        told
    }
    // Nor are they told that the one about themselves was made: with
    // the time and where they just were, that alone often says who
    // made it.
    assert_eq!(sees(&mut sam, &[]).await, 0);
    assert_eq!(sees(&mut ana, &[&about_sam]).await, 1);
    assert_eq!(sees(&mut kim, &[&about_sam, &about_ana]).await, 2);
    assert_eq!(
        sees(&mut eve, &[&about_sam, &about_ana, &about_kim]).await,
        3
    );
    // Asking for the state anew leaves it out too.
    send(&mut sam, ClientMessage::Admin(AdminRequest::State)).await;
    assert_eq!(sees(&mut sam, &[]).await, 0);
    admin_says_no(
        &mut sam,
        AdminRequest::CaseDetail {
            id: about_ana.clone(),
        },
        "at your level or above",
    )
    .await;

    // Nobody resolves or deletes the report about themselves, though
    // they know its id.
    let resolve = |id: &String| AdminRequest::ResolveReport {
        id: id.clone(),
        outcome: ReportOutcome::False,
    };
    let delete = |id: &String| AdminRequest::DeleteReport { id: id.clone() };
    let own = "That report is about your own account. Someone else on the staff handles it.";
    admin_says_no(&mut sam, resolve(&about_sam), own).await;
    admin_says_no(&mut sam, delete(&about_sam), own).await;
    admin_says_no(&mut ana, delete(&about_ana), own).await;
    admin_says_no(&mut kim, resolve(&about_kim), own).await;
    // Nor one about the staff at their level or above.
    let above = "is one of the server's staff at your level or above";
    admin_says_no(&mut sam, delete(&about_ana), above).await;
    admin_says_no(&mut sam, resolve(&about_kim), above).await;
    admin_says_no(&mut ana, resolve(&about_kim), above).await;
    assert_eq!(server.db.reports(false).await.unwrap().len(), 3);

    // The Admin resolves the report about the Moderator, an Owner the
    // one about the Admin, and the other Owner deletes the one about
    // the first.
    send(&mut ana, ClientMessage::Admin(resolve(&about_sam))).await;
    sees(&mut ana, &[]).await;
    send(&mut kim, ClientMessage::Admin(resolve(&about_ana))).await;
    sees(&mut kim, &[]).await;
    send(&mut eve, ClientMessage::Admin(delete(&about_kim))).await;
    sees(&mut eve, &[]).await;
    assert!(server.db.reports(false).await.unwrap().is_empty());
}

#[tokio::test]
async fn reports_reach_moderators_and_stay_out_of_logs() {
    let logs = LogBuf::default();
    let _logging = logs.capture();
    let server = start().await;
    server.db.set_moderator("Sam", true).await.unwrap();
    let mut sam = login(&server.url, "Sam").await;
    admin_state(&mut sam).await;
    let mut kim = connect(&server.url, "Kim").await;
    let club = plain_channel(&mut kim, "Club").await;
    let words = |text: &str| hermod_proto::ReportedItem {
        seq: None,
        from: "ana@example.org".into(),
        at: 1_765_400_000,
        kind: hermod_proto::ReportedKind::Text { text: text.into() },
    };
    let report = |about: &str, note: &str, text: &str| ClientMessage::Report {
        report: hermod_proto::NewReport {
            id: uuid::Uuid::now_v7().as_hyphenated().to_string(),
            about: hermod_proto::ReportAbout::Person {
                address: about.into(),
            },
            category: hermod_proto::ReportCategory::Harassment,
            note: note.into(),
            items: vec![words(text)],
            room: Some(club.id()),
            hub: None,
            forward: false,
            forward_with_name: false,
            forward_note: false,
        },
    };

    for (bad, says) in [
        (report("Ana", "rude", "words"), "full address"),
        (
            report(
                "ana@example.org",
                &"x".repeat(hermod_proto::MAX_REPORT_NOTE + 1),
                "words",
            ),
            "The note is too long",
        ),
        (
            report(
                "ana@example.org",
                "rude",
                &"x".repeat(hermod_proto::MAX_REPORT_TEXT + 1),
            ),
            "An item in the report is too long.",
        ),
    ] {
        // The refusal names the report it is about.
        let ClientMessage::Report { report: ref sent } = bad else {
            unreachable!()
        };
        let sent = sent.id.clone();
        send(&mut kim.ws, bad).await;
        loop {
            match recv_event(&mut kim.ws).await {
                ServerMessage::ReportRefused { id, reason } => {
                    assert_eq!(id, sent);
                    assert!(reason.contains(says), "{reason}");
                    break;
                }
                ServerMessage::Error { message } => panic!("a plain error: {message}"),
                _ => {}
            }
        }
    }
    send(
        &mut kim.ws,
        report(
            "ana@example.org",
            "a secret reason",
            "the very secret words",
        ),
    )
    .await;
    wait_for(&mut kim.ws, |m| {
        matches!(m, ServerMessage::ReportSent { .. }).then_some(())
    })
    .await;
    let ServerMessage::AdminState { reports, .. } = admin_state(&mut sam).await else {
        unreachable!()
    };
    assert_eq!(reports.len(), 1);
    let summary = &reports[0];
    let queue = serde_json::to_string(summary).unwrap();
    assert!(!queue.contains("Kim@") && !queue.contains("secret") && !queue.contains(&club.id()));
    let kept = read_case(&mut sam, &summary.id).await;
    assert_eq!(kept.from, "Kim@example.org");
    assert_eq!(
        kept.summary.about,
        hermod_proto::CaseSubject::Person {
            address: "ana@example.org".into()
        }
    );
    assert_eq!(
        server
            .db
            .report(&summary.id)
            .await
            .unwrap()
            .unwrap()
            .report
            .channel
            .as_deref(),
        Some("&Club")
    );
    assert_eq!(kept.note, "a secret reason");
    assert_eq!(kept.items, [words("the very secret words")]);

    let ServerMessage::AdminState { reports, .. } = admin_done(
        &mut sam,
        AdminRequest::ResolveReport {
            id: summary.id.clone(),
            outcome: hermod_proto::ReportOutcome::Acted,
        },
    )
    .await
    else {
        unreachable!()
    };
    assert!(reports.is_empty());

    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("a report was made"), "{logged}");
    assert!(
        !logged.contains("secret"),
        "what a report says reached the logs: {logged}"
    );
}

/// Sends an admin request and waits for the line that says it was done.
async fn admin_said(ws: &mut Ws, request: AdminRequest) -> String {
    send(ws, ClientMessage::Admin(request)).await;
    loop {
        match recv(ws).await {
            ServerMessage::Notice { message } => return message,
            ServerMessage::Error { message } => panic!("admin request failed: {message}"),
            _ => continue,
        }
    }
}

/// Lifting what the staff did to an account is an act on that account
/// like any other. Nobody lifts their own suspension or restriction, or
/// that of someone at their level or above, whom someone above them may
/// have suspended. A suspended staff member carries out nothing at all.
/// Disabling and enabling go by the same levels.
#[tokio::test]
async fn staff_lift_nothing_of_their_own_or_of_those_at_their_level() {
    let server = start().await;
    let db = &server.db;
    db.set_admin("Kim", true).await.unwrap();
    db.set_admin("Sam", true).await.unwrap();
    db.set_moderator("Ana", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    admin_state(&mut kim).await;
    let mut sam = login(&server.url, "Sam").await;
    admin_state(&mut sam).await;
    let mut ana = login(&server.url, "Ana").await;
    admin_state(&mut ana).await;
    let named = |name: &str| name.to_string();
    let later = hermod_server::history::now() + 3600;
    let suspended = |name: &'static str| async move {
        let account = db.find_user(name).await.unwrap().unwrap();
        account.suspension(hermod_server::history::now()).is_some()
    };

    // The operator suspends Sam from the command line. Until the server
    // next looks, Sam's app is still connected: it lifts nothing, and
    // does nothing else as one of the staff either.
    assert!(
        db.suspend(operator(), "Sam", later, "From the command line.")
            .await
            .unwrap()
    );
    for request in [
        AdminRequest::Unsuspend { name: named("Sam") },
        AdminRequest::State,
        AdminRequest::Disable { name: named("Ana") },
    ] {
        admin_says_no(&mut sam, request, "Only server staff").await;
    }
    assert!(suspended("Sam").await);
    // Kim is an admin as Sam is: she does not lift it either. An owner
    // does, or the command line.
    admin_says_no(
        &mut kim,
        AdminRequest::Unsuspend { name: named("Sam") },
        "at your level or above",
    )
    .await;
    assert!(suspended("Sam").await);
    // Someone below her she suspends and lets back in.
    let done = admin_said(
        &mut kim,
        AdminRequest::Suspend {
            name: named("Ana"),
            seconds: 3600,
            reason: String::new(),
            report: None,
        },
    )
    .await;
    assert!(done.starts_with("Suspended Ana"), "{done}");
    let done = admin_said(&mut kim, AdminRequest::Unsuspend { name: named("Ana") }).await;
    assert_eq!(done, "Ana can log in again.");
    assert!(
        db.unsuspend(operator(), "Sam", hermod_server::history::now())
            .await
            .unwrap()
    );

    // Kept out of public channels: a moderator does not let herself
    // back in, or an admin.
    let mut ana = login(&server.url, "Ana").await;
    admin_state(&mut ana).await;
    assert!(db.set_restricted("Ana", true).await.unwrap());
    assert!(db.set_restricted("Sam", true).await.unwrap());
    admin_says_no(
        &mut ana,
        AdminRequest::Unrestrict { name: named("Ana") },
        "your own account",
    )
    .await;
    admin_says_no(
        &mut ana,
        AdminRequest::Unrestrict { name: named("Sam") },
        "at your level or above",
    )
    .await;
    for name in ["Ana", "Sam"] {
        assert!(db.find_user(name).await.unwrap().unwrap().restricted);
    }
    let done = admin_said(&mut kim, AdminRequest::Unrestrict { name: named("Ana") }).await;
    assert_eq!(done, "Ana can open public channels again.");

    // Disabling and enabling: not someone at the same level, whichever
    // way. Someone below, both ways.
    admin_says_no(
        &mut kim,
        AdminRequest::Disable { name: named("Sam") },
        "at your level or above",
    )
    .await;
    assert!(db.set_disabled(operator(), "Sam", true).await.unwrap());
    admin_says_no(
        &mut kim,
        AdminRequest::Enable { name: named("Sam") },
        "at your level or above",
    )
    .await;
    assert!(db.find_user("Sam").await.unwrap().unwrap().disabled);
    admin_done(&mut kim, AdminRequest::Disable { name: named("Ana") }).await;
    admin_done(&mut kim, AdminRequest::Enable { name: named("Ana") }).await;
    admin_says_no(
        &mut kim,
        AdminRequest::Enable { name: named("Kim") },
        "your own account",
    )
    .await;
}

/// Waits for the server to end a connection, with the suspension it
/// gives: until when, and the reason.
async fn ended_suspended(ws: &mut Ws) -> (i64, String) {
    let mut told = None;
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.inner.next().await {
                Some(Ok(Message::Text(t))) => {
                    if let Ok(ServerMessage::Suspended { until, reason }) =
                        ServerMessage::from_json(t.as_str())
                    {
                        told = Some((until, reason));
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "the connection stayed open");
    told.expect("told it is suspended")
}

#[tokio::test]
async fn staff_warn_an_account_once_and_say_nothing_else() {
    let server = start().await;
    server.db.set_moderator("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    admin_state(&mut kim).await;
    let warn = |name: &str, text: &str| AdminRequest::Warn {
        name: name.into(),
        text: text.into(),
        report: None,
    };

    // Someone logged in is told at once, on every device they have on.
    let mut sam = login(&server.url, "Sam").await;
    let (mut phone, _) = login_as(&server.url, "Sam", "sam-phone").await;
    let done = admin_said(&mut kim, warn("Sam", "Stop posting the same link.")).await;
    assert!(done.starts_with("Warned Sam."), "{done}");
    for ws in [&mut sam, &mut phone] {
        let text = wait_for(ws, |m| match m {
            ServerMessage::Warning { text, .. } => Some(text),
            _ => None,
        })
        .await;
        assert_eq!(text, "Stop posting the same link.");
    }
    assert!(server.db.waiting_warnings(None).await.unwrap().is_empty());

    // Someone who is not gets it at their next login, and only then.
    admin_said(&mut kim, warn("ana@example.org", "Mind the channel rules.")).await;
    assert_eq!(server.db.waiting_warnings(None).await.unwrap().len(), 1);
    let mut ana = login(&server.url, "Ana").await;
    let text = wait_for(&mut ana, |m| match m {
        ServerMessage::Warning { text, .. } => Some(text),
        _ => None,
    })
    .await;
    assert_eq!(text, "Mind the channel rules.");
    drop(ana);
    let mut ana = login(&server.url, "Ana").await;
    send(&mut ana, ClientMessage::VaultGet).await;
    loop {
        match recv(&mut ana).await {
            ServerMessage::Warning { .. } => panic!("a warning was given twice"),
            ServerMessage::Vault { .. } => break,
            _ => continue,
        }
    }

    // What is refused: nothing to say, too much, control characters,
    // oneself, someone who is not here, an account of another server,
    // and a report that does not exist.
    for (request, says) in [
        (warn("Sam", "  "), "needs some text"),
        (
            warn("Sam", &"x".repeat(hermod_proto::MAX_WARNING_CHARS + 1)),
            "too long",
        ),
        (warn("Sam", "bell \u{7} rings"), "control characters"),
        (warn("Kim", "Stop."), "your own account"),
        (warn("Nobody", "Stop."), "No account named"),
        (warn("sam@example.net", "Stop."), "another server"),
        (
            AdminRequest::Warn {
                name: "Sam".into(),
                text: "Stop.".into(),
                report: Some("019b0f5e-7c3a-7abc-8def-0123456789ab".into()),
            },
            "There is no report",
        ),
    ] {
        admin_says_no(&mut kim, request, says).await;
    }
    // Staff act on nobody at their own level or above, and an owner is
    // acted on only from the command line.
    server.db.set_moderator("Sam", true).await.unwrap();
    admin_says_no(&mut kim, warn("Sam", "Stop."), "at your level or above").await;
    server.db.set_owner("Ana", true).await.unwrap();
    admin_says_no(&mut kim, warn("Ana", "Stop."), "server Owner").await;
    // Someone without a role warns nobody.
    server.db.set_moderator("Sam", false).await.unwrap();
    admin_says_no(&mut sam, warn("Kim", "Stop."), "Only server staff").await;
    assert!(server.db.waiting_warnings(None).await.unwrap().is_empty());

    // The record says who warned whom, and names no reporter.
    let audit = server.db.audit_list(0).await.unwrap();
    let warned: Vec<_> = audit.iter().filter(|e| e.action == "warned").collect();
    assert_eq!(warned.len(), 2, "{audit:?}");
    assert_eq!(warned[0].admin, "Kim@example.org");
    assert_eq!(warned[0].about, "Sam@example.org");
    assert_eq!(warned[0].report, None);
}

#[tokio::test]
async fn a_suspended_account_cannot_log_in_until_the_time_has_passed() {
    let server = start_with(Config {
        domain: "example.org".into(),
        session_check: Duration::from_millis(200),
        ..Config::default()
    })
    .await;
    server.db.set_admin("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    admin_state(&mut kim).await;
    let suspend = |name: &str, seconds: u64, reason: &str| AdminRequest::Suspend {
        name: name.into(),
        seconds,
        reason: reason.into(),
        report: None,
    };

    // Sam has a device that stays logged in.
    let (mut sam, reply) =
        first_reply(&server.url, password_login("Sam", Some("Laptop"), None)).await;
    let ServerMessage::Welcome {
        device_token: Some(token),
        ..
    } = reply
    else {
        panic!("expected a welcome with a device token, got {reply:?}")
    };

    // Suspended: the open connection is told until when and why, and
    // ends.
    let before = hermod_server::history::now();
    let done = admin_said(&mut kim, suspend("Sam", 3600, "Threats in Lobby.")).await;
    assert!(done.starts_with("Suspended Sam until "), "{done}");
    let (until, reason) = ended_suspended(&mut sam).await;
    assert!((before + 3600..=before + 3605).contains(&until), "{until}");
    assert_eq!(reason, "Threats in Lobby.");

    // Neither the password nor the saved login gets in, and both are
    // told the same. The saved login is kept.
    for hello in [
        password_login("Sam", None, None),
        token_login(&token, None).into(),
    ] {
        let (_, reply) = first_reply(&server.url, hello).await;
        assert!(
            matches!(&reply, ServerMessage::Suspended { until: u, reason } if *u == until && reason == "Threats in Lobby."),
            "{reply:?}"
        );
    }
    // A wrong password still says only that: not whether the account
    // is suspended.
    let wrong = Hello::Login {
        username: "Sam".into(),
        password: "not the password".into(),
        protocol: PROTOCOL_VERSION,
        device: None,
        key_device: None,
    };
    let (_, reply) = first_reply(&server.url, wrong).await;
    assert!(
        matches!(&reply, ServerMessage::Error { message } if message == "Wrong address or password."),
        "{reply:?}"
    );

    // Like a disabled account, it is not in the directory meanwhile.
    send_room(
        &mut kim,
        RoomRequest::Directory {
            name: "Sam".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim).await,
        RoomEvent::DirectoryEntry { identity: None, .. }
    ));
    // The account list says until when, and who is kept out of
    // public channels.
    assert!(server.db.set_restricted("Ana", true).await.unwrap());
    send(&mut kim, ClientMessage::Admin(AdminRequest::State)).await;
    // Earlier states may still be on their way: the one asked for now
    // is the first that has Ana kept out.
    let accounts = loop {
        let ServerMessage::AdminState { accounts, .. } = admin_state(&mut kim).await else {
            unreachable!()
        };
        if accounts.iter().any(|a| a.name == "Ana" && a.restricted) {
            break accounts;
        }
    };
    let listed = accounts.iter().find(|a| a.name == "Sam").unwrap();
    assert_eq!(listed.suspended_until, Some(until));
    assert!(!listed.restricted);
    let ana = accounts.iter().find(|a| a.name == "Ana").unwrap();
    assert!(ana.suspended_until.is_none());

    // Lifted early: the same saved login works again.
    let done = admin_said(&mut kim, AdminRequest::Unsuspend { name: "Sam".into() }).await;
    assert_eq!(done, "Sam can log in again.");
    let (mut sam, reply) = first_reply(&server.url, token_login(&token, None)).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");
    admin_says_no(
        &mut kim,
        AdminRequest::Unsuspend { name: "Sam".into() },
        "is not suspended",
    )
    .await;

    // One that ends by itself: nothing lifts it but the time. As the
    // command line does it, straight to the database; the running
    // server ends the connection.
    let soon = hermod_server::history::now() + 2;
    assert!(
        server
            .db
            .suspend(operator(), "Sam", soon, "")
            .await
            .unwrap()
    );
    let (told, reason) = ended_suspended(&mut sam).await;
    assert_eq!((told, reason.as_str()), (soon, ""));
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let (_sam, reply) = first_reply(&server.url, token_login(&token, None)).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");

    // What is refused: too short, too long, a reason that is too long,
    // oneself, an owner.
    for (request, says) in [
        (suspend("Sam", 59, ""), "one minute to five years"),
        (
            suspend("Sam", hermod_proto::MAX_SUSPEND_SECONDS + 1, ""),
            "one minute to five years",
        ),
        (
            suspend("Sam", 3600, &"x".repeat(hermod_proto::MAX_REASON_CHARS + 1)),
            "too long",
        ),
        (suspend("Kim", 3600, ""), "your own account"),
        (suspend("sam@example.net", 3600, ""), "another server"),
    ] {
        admin_says_no(&mut kim, request, says).await;
    }
    server.db.set_owner("Ana", true).await.unwrap();
    admin_says_no(&mut kim, suspend("Ana", 3600, ""), "server Owner").await;
    // A moderator suspends nobody.
    server.db.set_admin("Kim", false).await.unwrap();
    server.db.set_moderator("Kim", true).await.unwrap();
    admin_says_no(
        &mut kim,
        suspend("Sam", 3600, ""),
        "Only server Admins and Owners",
    )
    .await;
    let sam = server.db.find_user("Sam").await.unwrap().unwrap();
    assert!(sam.suspension(hermod_server::history::now()).is_none());
}

#[tokio::test]
async fn an_account_kept_out_of_public_channels_opens_and_creates_none() {
    let server = start().await;
    server.db.set_moderator("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    admin_state(&mut kim).await;
    let mut ana = connect(&server.url, "Ana").await;
    let club = plain_channel(&mut ana, "Club").await;
    let mut sam = connect(&server.url, "Sam").await;
    sam.open(&club).await;
    // A conversation between two people, which is not a channel.
    let talk = RoomKey::random();
    sam.open(&talk).await;
    // And an invite-only channel of his own.
    let den = RoomKey::random();
    let den_owner = ChannelAdmin::local(&server.db).await;
    private_channel(&mut sam, &den, &den_owner).await;
    sam.open(&den).await;

    let restrict = |name: &str| AdminRequest::Restrict {
        name: name.into(),
        reason: "Spam in Club.".into(),
        report: None,
    };
    let done = admin_said(&mut kim, restrict("Sam")).await;
    assert!(done.contains("kept out of public channels"), "{done}");
    // Put out of the public channel he had open, told whose staff did
    // it, and not of his conversation.
    let out = recv_room(&mut sam.ws).await;
    assert!(
        matches!(&out, RoomEvent::Restricted { room, server }
            if *room == club.id() && server == "example.org"),
        "{out:?}"
    );

    // He opens no public channel, and creates none.
    let open = sam.open_request(&club, None);
    send_room(&mut sam.ws, open).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Restricted { room, server } if room == club.id() && server == "example.org"
    ));
    send_room(
        &mut sam.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Mine".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { message, .. }
            if message == "An Admin of example.org keeps your account out of public channels."
    ));
    assert!(
        server
            .db
            .find_channel("Mine", "example.org", None)
            .await
            .unwrap()
            .is_none()
    );
    // Nor does he make the invite-only channel he has a public one.
    let mine = RoomKey::for_channel("Mine", "example.org", hermod_proto::Reach::Local);
    let public = move_request(
        &sam.challenge,
        &den_owner,
        &den.id(),
        &mine,
        Some("Mine"),
        1,
        0,
        b"sealed note",
    );
    send_room(&mut sam.ws, public).await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Error { message, .. }
            if message == "An Admin of example.org keeps your account out of public channels."
    ));
    assert_eq!(
        server
            .db
            .channel_by_room(&den.id())
            .await
            .unwrap()
            .map(|(name, _)| name),
        Some(None)
    );
    // Conversations are untouched: the one he has stays open, and
    // another opens.
    send_room(&mut sam.ws, RoomRequest::Leave { room: talk.id() }).await;
    sam.open(&talk).await;
    sam.open(&RoomKey::random()).await;

    // Doing it twice does nothing.
    assert!(
        server
            .db
            .find_user("Sam")
            .await
            .unwrap()
            .unwrap()
            .restricted
    );
    admin_says_no(&mut kim, restrict("Sam"), "already kept out").await;
    admin_says_no(&mut kim, restrict("Kim"), "your own account").await;
    admin_says_no(&mut kim, restrict("sam@"), "No account named").await;
    admin_says_no(&mut kim, restrict("sam@not a domain"), "not an address").await;

    // Let back in: the channel opens again.
    let done = admin_said(&mut kim, AdminRequest::Unrestrict { name: "Sam".into() }).await;
    assert_eq!(done, "Sam can open public channels again.");
    sam.open(&club).await;
    admin_says_no(
        &mut kim,
        AdminRequest::Unrestrict { name: "Sam".into() },
        "is not kept out",
    )
    .await;

    // The record holds each step, with the reason staff gave.
    let audit = server.db.audit_list(0).await.unwrap();
    let steps: Vec<(&str, &str)> = audit
        .iter()
        .map(|e| (e.action.as_str(), e.detail.as_str()))
        .collect();
    assert_eq!(
        steps,
        [
            ("closed public channels to", ""),
            ("opened public channels to", ""),
        ]
    );
}

fn operation() -> String {
    uuid::Uuid::now_v7().to_string()
}

fn public_action(
    c: &hermod_proto::ServerChannel,
    change: hermod_proto::ChannelAction,
) -> AdminRequest {
    AdminRequest::PublicChannelAction {
        reference: c.reference,
        revision: c.revision,
        operation: operation(),
        change,
    }
}

async fn read_case(ws: &mut Ws, id: &str) -> Box<hermod_proto::CaseDetail> {
    send(
        ws,
        ClientMessage::Admin(AdminRequest::CaseDetail { id: id.into() }),
    )
    .await;
    wait_for(ws, |m| match m {
        ServerMessage::CaseDetail { detail } => Some(detail),
        _ => None,
    })
    .await
}

/// Waits to be told the channel in `room` is suspended, and by whom.
async fn told_suspended(ws: &mut Ws, room: &str) {
    wait_room(ws, |e| {
        matches!(e, RoomEvent::ChannelSuspended { room: r, server }
            if r == room && server == "example.org")
    })
    .await;
}

#[tokio::test]
async fn a_suspended_channel_opens_for_nobody_until_it_is_lifted() {
    let server = start().await;
    server.db.set_moderator("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let club = plain_channel(&mut ana, "Club").await;
    let mut sam = connect(&server.url, "Sam").await;
    sam.open(&club).await;
    // A conversation between two people, which is not a channel.
    let talk = RoomKey::random();
    sam.open(&talk).await;
    drain(&mut ana.ws).await;

    let listed = server_channels(&mut kim.ws).await;
    let suspend = || {
        public_action(
            &listed[0],
            hermod_proto::ChannelAction::Suspend {
                reason: "Reports about it.".into(),
            },
        )
    };
    admin_says_no(&mut sam.ws, suspend(), "Only server staff").await;
    admin_says_no(
        &mut kim.ws,
        AdminRequest::ReportChannelAction {
            id: talk.id(),
            revision: 1,
            operation: operation(),
            change: hermod_proto::ChannelAction::Suspend {
                reason: String::new(),
            },
        },
        "unavailable",
    )
    .await;

    let done = admin_said(&mut kim.ws, suspend()).await;
    assert_eq!(
        done,
        "Channel suspended. Nobody can open it until the suspension is lifted."
    );
    // Everyone in it is put out and told whose staff did it: its
    // owner as much as anyone.
    told_suspended(&mut ana.ws, &club.id()).await;
    told_suspended(&mut sam.ws, &club.id()).await;
    // It opens for nobody: not its owner, not a member, not the staff.
    for person in [&mut ana, &mut sam, &mut kim] {
        let open = person.open_request(&club, None);
        send_room(&mut person.ws, open).await;
        told_suspended(&mut person.ws, &club.id()).await;
    }
    // Nobody is in it, so nothing is said there.
    send_room(
        &mut sam.ws,
        RoomRequest::Message {
            room: club.id(),
            item: hermod_proto::HistoryItem {
                epoch: 0,
                data: b"hello".to_vec(),
            },
            data: b"hello".to_vec(),
            owner: None,
        },
    )
    .await;
    room_error(&mut sam.ws, "Open the conversation first.").await;
    // Its name stays taken, and the conversation between two people is
    // untouched.
    send_room(
        &mut sam.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Club".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    wait_room(&mut sam.ws, |e| {
        matches!(e, RoomEvent::Channel { created: false, .. })
    })
    .await;
    send_room(&mut sam.ws, RoomRequest::Leave { room: talk.id() }).await;
    sam.open(&talk).await;

    // The staff's list says so, and doing it twice does nothing.
    let listed = server_channels(&mut kim.ws).await;
    let club_listed = listed.iter().find(|c| c.name == "Club").unwrap();
    assert_eq!(club_listed.suspensions.len(), 1);
    assert_eq!(club_listed.online, 0);
    admin_says_no(&mut kim.ws, suspend(), "unavailable").await;

    // Lifted: it opens again, for everyone.
    let lift = || {
        public_action(
            club_listed,
            hermod_proto::ChannelAction::Lift {
                hold: club_listed.suspensions[0].hold,
            },
        )
    };
    assert_eq!(
        admin_said(&mut kim.ws, lift()).await,
        "The channel can be opened again."
    );
    sam.open(&club).await;
    ana.open(&club).await;
    assert!(
        !server_channels(&mut kim.ws)
            .await
            .iter()
            .any(|c| !c.suspensions.is_empty())
    );
    admin_says_no(&mut kim.ws, lift(), "unavailable").await;
    // Free text is never an audit field.
    let audit = server.db.audit_list(0).await.unwrap();
    let steps: Vec<(&str, &str, &str, &str)> = audit
        .iter()
        .map(|e| {
            (
                e.admin.as_str(),
                e.action.as_str(),
                e.about.as_str(),
                e.detail.as_str(),
            )
        })
        .collect();
    assert_eq!(
        steps,
        [
            ("Kim@example.org", "suspended the channel", "&Club", ""),
            (
                "Kim@example.org",
                "lifted the suspension of the channel",
                "&Club",
                ""
            ),
        ]
    );
}

#[tokio::test]
async fn an_invite_only_channel_requires_a_bound_case_and_never_discloses_its_id() {
    let logs = LogBuf::default();
    let _logging = logs.capture();
    let server = start().await;
    server.db.set_moderator("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let admin = ChannelAdmin::local(&server.db).await;
    let key = RoomKey::random();
    private_channel(&mut ana, &key, &admin).await;
    ana.open(&key).await;
    let_in(&mut ana, &key).await;
    let mut sam = connect(&server.url, "Sam").await;
    sam.open(&key).await;
    drain(&mut ana.ws).await;

    assert!(server_channels(&mut kim.ws).await.is_empty());
    let file = |id: String| ClientMessage::Report {
        report: hermod_proto::NewReport {
            id,
            about: hermod_proto::ReportAbout::PrivateChannel { room: key.id() },
            category: hermod_proto::ReportCategory::Harassment,
            note: "Please review.".into(),
            items: vec![],
            room: Some(key.id()),
            hub: None,
            forward: false,
            forward_note: false,
            forward_with_name: false,
        },
    };
    let case = operation();
    send(&mut sam.ws, file(case.clone())).await;
    wait_for(&mut sam.ws, |m| {
        matches!(m, ServerMessage::ReportSent { .. }).then_some(())
    })
    .await;
    let detail = read_case(&mut kim.ws, &case).await;
    assert!(!serde_json::to_string(&detail).unwrap().contains(&key.id()));
    let revision = detail.revision.unwrap();
    let action = |id: &str, revision, change| AdminRequest::ReportChannelAction {
        id: id.into(),
        revision,
        operation: operation(),
        change,
    };
    let suspend = || hermod_proto::ChannelAction::Suspend {
        reason: "Please review.".into(),
    };
    admin_says_no(
        &mut kim.ws,
        action(&key.id(), revision, suspend()),
        "unavailable",
    )
    .await;
    let done = admin_said(&mut kim.ws, action(&case, revision, suspend())).await;
    assert_eq!(
        done,
        "Channel suspended. Nobody can open it until the suspension is lifted."
    );
    told_suspended(&mut ana.ws, &key.id()).await;
    told_suspended(&mut sam.ws, &key.id()).await;
    // Holding its key opens it for nobody.
    for person in [&mut ana, &mut sam] {
        let open = person.open_request(&key, None);
        send_room(&mut person.ws, open).await;
        told_suspended(&mut person.ws, &key.id()).await;
    }
    // Someone without its key learns nothing of it, as before.
    let wrong = RoomKey::random();
    let mut open = sam.open_request(&wrong, None);
    if let RoomRequest::Open { room, .. } = &mut open {
        *room = key.id();
    }
    send_room(&mut sam.ws, open).await;
    room_error(&mut sam.ws, "You do not have access to that conversation.").await;
    let listed = server_channels(&mut kim.ws).await;
    assert!(listed.is_empty());
    let audit = server.db.audit_list(0).await.unwrap();
    assert!(!format!("{audit:?}").contains(&key.id()));
    assert!(
        audit
            .iter()
            .any(|a| a.action == "suspended the channel" && a.report.as_ref() == Some(&case))
    );
    let detail = read_case(&mut kim.ws, &case).await;
    let receipt = detail.revision.unwrap();
    assert_eq!(detail.suspensions.len(), 1);
    let hold = detail.suspensions[0].hold;
    admin_says_no(
        &mut kim.ws,
        action(
            &case,
            receipt,
            hermod_proto::ChannelAction::Lift {
                hold: hermod_proto::binding::Id::fresh(),
            },
        ),
        "unavailable",
    )
    .await;
    admin_says_no(
        &mut kim.ws,
        action(
            &case,
            receipt,
            hermod_proto::ChannelAction::Delete { confirmed: true },
        ),
        "unavailable",
    )
    .await;
    assert_eq!(
        admin_said(
            &mut kim.ws,
            action(&case, receipt, hermod_proto::ChannelAction::Lift { hold })
        )
        .await,
        "The channel can be opened again."
    );
    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("a report was made"));
    assert!(!logged.contains(&key.id()));
    ana.open(&key).await;
    sam.open(&key).await;
}

/// A channel's staff put out and ban only those below them: not
/// someone of their own rank, and not someone above.
#[tokio::test]
async fn a_channels_staff_act_only_on_those_below_them() {
    use hermod_proto::moderation::{Level, Policy};
    let server = start().await;
    for name in ["Bo", "Rae"] {
        server.db.create_user(name, PASSWORD).await.unwrap();
    }
    let keys = [
        ChannelAdmin::named(&server.db, "Kim").await,
        ChannelAdmin::named(&server.db, "Rae").await,
        ChannelAdmin::generate(),
        ChannelAdmin::generate(),
        ChannelAdmin::generate(),
    ];
    let (kim_key, root_key, sam_key, ana_key, bo_key) =
        (&keys[0], &keys[1], &keys[2], &keys[3], &keys[4]);
    let room = channel_room("Ranks");
    let team = vec![
        staff(kim_key, "Kim", Level::Owner),
        staff(root_key, "Rae", Level::Owner),
        staff(sam_key, "Sam", Level::Admin),
        staff(ana_key, "Ana", Level::Admin),
        staff(bo_key, "Bo", Level::Moderator),
    ];
    let mut kim = connect(&server.url, "Kim").await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Ranks".into(),
            roster: Some(kim_key.0.sign_roster(
                &hermod_proto::moderation::NextRoster::first(&room).roster(team.clone()),
            )),
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    let channel = RoomKey::for_channel("Ranks", "example.org", hermod_proto::Reach::Local);
    let mut root = connect(&server.url, "Rae").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut bo = connect(&server.url, "Bo").await;
    kim.open(&channel).await;
    root.open(&channel).await;
    sam.open(&channel).await;
    ana.open(&channel).await;
    bo.open(&channel).await;
    // Signed for the account, however its address is written.
    let kick = |by: &ChannelAdmin, who: &str| RoomRequest::Kick {
        room: room.clone(),
        action: by.kick(&room, who),
    };
    let refused = "You cannot kick someone with the same or a higher role in this channel.";

    // An admin does not put out another admin, or an owner.
    for who in ["ana@example.org", "kim@example.org"] {
        send_room(&mut sam.ws, kick(sam_key, who)).await;
        room_error(&mut sam.ws, refused).await;
    }
    // Nor an owner another owner, or a moderator an admin.
    send_room(&mut kim.ws, kick(kim_key, "rae@example.org")).await;
    room_error(&mut kim.ws, refused).await;
    send_room(&mut bo.ws, kick(bo_key, "sam@example.org")).await;
    room_error(&mut bo.ws, refused).await;
    // Nobody was put out by any of it.
    for ws in [&mut kim.ws, &mut root.ws, &mut sam.ws, &mut ana.ws] {
        drain(ws).await;
    }
    // Nor does anyone put out their own account, which is of their
    // own level: a kick names an account, every device of it.
    send_room(&mut sam.ws, kick(sam_key, "sam@example.org")).await;
    room_error(&mut sam.ws, refused).await;
    // A kick puts out every device of the account.
    let (mut second, _) = login_as(&server.url, "Bo", "bo-second").await;
    let second_challenge = challenge(&mut second).await;
    let mut second = Person {
        ws: second,
        challenge: second_challenge,
        name: "Bo".into(),
        secret: bo.secret.clone(),
    };
    second.open(&channel).await;
    // Those below: the admin puts out the moderator, the owner the
    // admin.
    send_room(&mut sam.ws, kick(sam_key, "Bo@Example.Org")).await;
    for ws in [&mut bo.ws, &mut second.ws] {
        assert_eq!(
            next_room_news(ws).await,
            RoomEvent::Kicked { room: room.clone() }
        );
    }
    send_room(&mut kim.ws, kick(kim_key, "ana@example.org")).await;
    assert_eq!(
        next_room_news(&mut ana.ws).await,
        RoomEvent::Kicked { room: room.clone() }
    );
    ana.open(&channel).await;

    // Bans go the same way. An admin does not ban another admin.
    let rules = |version: u64, talk_limit: u32, banned: &[&str]| Policy {
        room: room.clone(),
        version,
        talk_limit,
        banned: banned
            .iter()
            .map(|name| format!("{}@example.org", name.to_lowercase()))
            .collect(),
        ..Default::default()
    };
    let set = |by: &ChannelAdmin, rules: &Policy| RoomRequest::SetPolicy {
        room: room.clone(),
        policy: by.sign_policy(rules),
    };
    let no_ban = "You cannot ban someone with the same or a higher role in this channel.";
    send_room(&mut sam.ws, set(sam_key, &rules(1, 0, &["Ana"]))).await;
    room_error(&mut sam.ws, no_ban).await;
    // Nor an owner another owner. An owner above the signer is refused
    // as before, by what everyone holds the rules to.
    send_room(&mut kim.ws, set(kim_key, &rules(1, 0, &["Rae"]))).await;
    room_error(&mut kim.ws, no_ban).await;
    send_room(&mut sam.ws, set(sam_key, &rules(1, 0, &["Kim"]))).await;
    room_error(&mut sam.ws, "higher role than the signer").await;
    assert!(
        server
            .db
            .channel_by_room(&room)
            .await
            .unwrap()
            .unwrap()
            .1
            .unwrap()
            .policy
            .is_none(),
        "no rules were taken"
    );
    // The admin bans the moderator, and the owner the other admin, who
    // is put out.
    let changed = |e: &RoomEvent| matches!(e, RoomEvent::ChannelChanged { .. });
    send_room(&mut sam.ws, set(sam_key, &rules(1, 0, &["Bo"]))).await;
    wait_room(&mut sam.ws, changed).await;
    send_room(&mut kim.ws, set(kim_key, &rules(2, 0, &["Bo", "Ana"]))).await;
    wait_room(&mut ana.ws, |e| matches!(e, RoomEvent::Banned { .. })).await;
    wait_room(&mut sam.ws, changed).await;
    // Rules are signed whole. The admin changes the talk time limit,
    // and signs again that the other admin, whom the owner banned,
    // stays out: that is no ban of his.
    send_room(&mut sam.ws, set(sam_key, &rules(3, 20, &["Bo", "Ana"]))).await;
    wait_room(&mut sam.ws, |e| {
        matches!(e, RoomEvent::ChannelChanged { talk_limit: 20, .. })
    })
    .await;
    // He lets her back in, and then cannot ban her again.
    send_room(&mut sam.ws, set(sam_key, &rules(4, 20, &["Bo"]))).await;
    wait_room(&mut sam.ws, changed).await;
    send_room(&mut sam.ws, set(sam_key, &rules(5, 20, &["Bo", "Ana"]))).await;
    room_error(&mut sam.ws, no_ban).await;

    // With a new staff list it is the new one that counts. An owner
    // does not ban another owner in the change that keeps them one.
    let (_, stored) = server.db.channel_by_room(&room).await.unwrap().unwrap();
    let at = stored.unwrap().admins(None).unwrap().next().unwrap();
    let with_root = |level: Level| {
        let mut team = team.clone();
        team[1] = staff(root_key, "Rae", level);
        team
    };
    let set_staff =
        |team: Vec<hermod_proto::moderation::Admin>, rules: &Policy| RoomRequest::SetAdmins {
            room: room.clone(),
            roster: kim_key.0.sign_roster(&at.roster(team)),
            policy: kim_key.sign_policy_under(rules, 2),
        };
    send_room(
        &mut kim.ws,
        set_staff(with_root(Level::Owner), &rules(5, 20, &["Bo", "Rae"])),
    )
    .await;
    room_error(&mut kim.ws, no_ban).await;
    // Made an admin by it, the other owner is below the signer, and is
    // banned by the same change.
    drain(&mut root.ws).await;
    send_room(
        &mut kim.ws,
        set_staff(with_root(Level::Admin), &rules(5, 20, &["Bo", "Rae"])),
    )
    .await;
    wait_room(&mut root.ws, |e| matches!(e, RoomEvent::Banned { .. })).await;
}

/// A channel is typed with `#` in front, a person without, and one
/// typed where the other is asked for is told what to type.
#[tokio::test]
async fn channels_and_people_are_told_apart_by_how_they_are_written() {
    let server = start().await;
    let (mut kim, _) = login_as(&server.url, "Kim", "kim-device-1").await;
    let _sam = login(&server.url, "Sam").await;
    let create = |name: &str| RoomRequest::ChannelCreate {
        federated: false,
        name: name.into(),
        roster: None,
        rules: None,
    };
    // Its name alone, or with & in front for a channel on this server
    // only: one channel, made once, and kept without the sign.
    send_room(&mut kim, create("&Hiking")).await;
    assert_eq!(
        recv_room(&mut kim).await,
        RoomEvent::Channel {
            local: true,
            query: "&Hiking".into(),
            name: Some("Hiking".into()),
            created: true,
            invite_only: false,
            problem: None,
        }
    );
    // With # in front a channel that other servers can reach is meant.
    // There is none, and this server, which talks to no other, makes
    // none.
    for typed in ["#hiking", "#HIKING@example.org"] {
        for reach in [None, Some(hermod_proto::Reach::Local)] {
            send_room(
                &mut kim,
                RoomRequest::ChannelFind {
                    reach,
                    name: typed.into(),
                },
            )
            .await;
            assert_eq!(
                recv_room(&mut kim).await,
                RoomEvent::Channel {
                    local: false,
                    query: typed.into(),
                    name: None,
                    created: false,
                    invite_only: false,
                    problem: None,
                },
                "{typed}"
            );
        }
        send_room(&mut kim, create(typed)).await;
        error_saying(
            &mut kim,
            "This server does not talk to other servers, so its channels live on it only.",
        )
        .await;
    }
    // Asked for as one that other servers can reach, it is not found.
    send_room(
        &mut kim,
        RoomRequest::ChannelFind {
            reach: Some(hermod_proto::Reach::Federated),
            name: "Hiking".into(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim).await,
        RoomEvent::Channel { name: None, .. }
    ));
    // A channel written with & has no server in its address, and the
    // sign is not part of a name.
    send_room(&mut kim, create("&Hiking@example.org")).await;
    error_saying(
        &mut kim,
        "A channel written with & is on one server only, and has no server in its address. Type &Hiking, or #Hiking@example.org for a channel that other servers can reach.",
    )
    .await;
    send_room(&mut kim, create("&&Hiking")).await;
    error_saying(&mut kim, "Invalid channel name: name cannot start with &.").await;
    for typed in ["Hiking", "&hiking", " &HIKING "] {
        send_room(
            &mut kim,
            RoomRequest::ChannelFind {
                reach: None,
                name: typed.into(),
            },
        )
        .await;
        assert_eq!(
            recv_room(&mut kim).await,
            RoomEvent::Channel {
                local: true,
                query: typed.into(),
                name: Some("Hiking".into()),
                created: false,
                invite_only: false,
                problem: None,
            },
            "{typed}"
        );
        send_room(&mut kim, create(typed)).await;
        assert!(
            matches!(
                recv_room(&mut kim).await,
                RoomEvent::Channel { created: false, .. }
            ),
            "{typed}"
        );
    }
    assert_eq!(server.db.list_channels().await.unwrap(), ["Hiking"]);

    // Without the sign that is how a person is written.
    let add_sign =
        "A channel's address starts with #. If you mean the channel, type #Hiking@example.org.";
    send_room(
        &mut kim,
        RoomRequest::ChannelFind {
            reach: None,
            name: "Hiking@example.org".into(),
        },
    )
    .await;
    error_saying(&mut kim, add_sign).await;
    send_room(&mut kim, create("Hiking@example.org")).await;
    error_saying(&mut kim, add_sign).await;
    // A person, or a whole server, where a channel is asked for.
    for typed in ["@sam@example.org", "@example.org"] {
        send_room(
            &mut kim,
            RoomRequest::ChannelFind {
                reach: None,
                name: typed.into(),
            },
        )
        .await;
        error_saying(
            &mut kim,
            &format!(
                "{typed} is not a channel. A channel's address looks like #General@example.org."
            ),
        )
        .await;
    }
    // The sign is not part of a name.
    send_room(&mut kim, create("##Hiking")).await;
    error_saying(&mut kim, "Invalid channel name: name cannot start with #.").await;

    // A channel where a person is asked for.
    send_room(
        &mut kim,
        RoomRequest::Directory {
            name: "#Hiking@example.org".into(),
            fresh: false,
            log_size: None,
        },
    )
    .await;
    error_saying(
        &mut kim,
        "#Hiking@example.org is a channel, not a person. A person's address looks like kim@example.org.",
    )
    .await;
    // A person's whole address may have @ in front. It is never given
    // back that way.
    for typed in ["sam", "sam@example.org", "@sam@example.org"] {
        send_room(
            &mut kim,
            RoomRequest::Directory {
                name: typed.into(),
                fresh: false,
                log_size: None,
            },
        )
        .await;
        let RoomEvent::DirectoryEntry { name, .. } = recv_room(&mut kim).await else {
            panic!("{typed}")
        };
        assert!(name.eq_ignore_ascii_case("sam"), "{typed}: {name}");
    }
    // An account's name does not start with the sign either.
    assert!(
        server
            .db
            .create_user("#Hiking", "correct horse")
            .await
            .is_err()
    );
}

/// The channel limits the server answers an account with.
async fn channel_limits(ws: &mut Ws) -> (hermod_proto::ChannelPool, hermod_proto::ChannelPool) {
    send(ws, ClientMessage::ChannelLimits).await;
    wait_for(ws, |m| match m {
        ServerMessage::ChannelLimits { public, private } => Some((public, private)),
        _ => None,
    })
    .await
}

/// As it starts, a server's public channels are its staff's to make,
/// and each account has a pool of invite-only channels.
#[tokio::test]
async fn a_new_server_keeps_public_channels_for_its_staff() {
    use hermod_proto::ChannelPool;
    let server = start_as_shipped(Config {
        domain: "example.org".into(),
        ..Config::default()
    })
    .await;
    let create = |name: &str| RoomRequest::ChannelCreate {
        federated: false,
        name: name.into(),
        roster: None,
        rules: None,
    };
    let mut sam = connect(&server.url, "Sam").await;
    send_room(&mut sam.ws, create("Lobby")).await;
    error_saying(
        &mut sam.ws,
        "Only server staff can create public channels here.",
    )
    .await;
    assert_eq!(
        channel_limits(&mut sam.ws).await,
        (
            ChannelPool {
                allowed: false,
                used: 0,
                most: 0
            },
            ChannelPool {
                allowed: true,
                used: 0,
                most: 25
            }
        )
    );
    // He makes an invite-only one, and cannot make it public: that
    // would be a public channel made by someone who may not.
    let admin = ChannelAdmin::local(&server.db).await;
    let key = RoomKey::random();
    private_channel(&mut sam, &key, &admin).await;
    sam.open(&key).await;
    let_in(&mut sam, &key).await;
    let public = RoomKey::for_channel("Lobby", "example.org", hermod_proto::Reach::Local);
    let made_public = move_request(
        &sam.challenge,
        &admin,
        &key.id(),
        &public,
        Some("Lobby"),
        1,
        0,
        b"sealed note",
    );
    send_room(&mut sam.ws, made_public).await;
    error_saying(
        &mut sam.ws,
        "Only server staff can create public channels here.",
    )
    .await;
    // A moderator is staff, and makes one.
    server.db.set_moderator("Ana", true).await.unwrap();
    let mut ana = connect(&server.url, "Ana").await;
    plain_channel(&mut ana, "Lobby").await;
    // An owner opens public channels to everyone.
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    admin_state(&mut kim.ws).await;
    admin_done(
        &mut kim.ws,
        AdminRequest::SetSettings {
            change: SettingsChange {
                public_channels: Some(hermod_proto::ChannelMakers::Everyone),
                ..Default::default()
            },
        },
    )
    .await;
    plain_channel(&mut sam, "Den").await;
    let (public, private) = channel_limits(&mut sam.ws).await;
    assert_eq!((public.allowed, public.used), (true, 1));
    assert_eq!((private.used, private.most), (1, 25));
}

/// Where the server keeps a kind of channel to its admins and owners,
/// a moderator is not enough: for a public channel on this server only
/// or open to other servers, for the public list, and for an
/// invite-only channel.
#[tokio::test]
async fn admins_and_owners_alone_make_channels_where_the_server_says_so() {
    use hermod_proto::ChannelMakers;
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let server = start_as_shipped(Config {
        domain: "example.org".into(),
        ..Config::default()
    })
    .await;
    server.db.set_owner("Kim", true).await.unwrap();
    server.db.set_admin("Ana", true).await.unwrap();
    server.db.set_moderator("Sam", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    admin_state(&mut kim.ws).await;
    let set = |change: SettingsChange| AdminRequest::SetSettings { change };
    admin_done(
        &mut kim.ws,
        set(SettingsChange {
            public_channels: Some(ChannelMakers::Admins),
            ..Default::default()
        }),
    )
    .await;

    // A moderator is staff, and still may not make a public channel.
    let mut sam = connect(&server.url, "Sam").await;
    send_room(
        &mut sam.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Lobby".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    error_saying(
        &mut sam.ws,
        "Only the server's Admins and Owners can create public channels here.",
    )
    .await;
    assert!(!channel_limits(&mut sam.ws).await.0.allowed);
    // Nor put a channel of Sam's on the public list.
    async fn owner_key(person: &mut Person) -> AccountSecret {
        match &person.secret {
            Some(key) => key.clone(),
            None => with_identity(person).await,
        }
    }
    let own = |address: &str, key: &RoomKey, secret: AccountSecret| {
        let roster = secret.sign_roster(&NextRoster::first(&key.id()).roster(vec![Admin {
            address: address.into(),
            key: secret.identity_key(),
            level: Level::Owner,
        }]));
        (
            secret,
            RoomRequest::PrivateChannelCreate {
                auth_key: key.auth_key(),
                federated: false,
                room: key.id(),
                roster,
                rules: None,
            },
        )
    };
    let sams = RoomKey::random();
    let (sam_secret, create) = own("sam@example.org", &sams, owner_key(&mut sam).await);
    send_room(&mut sam.ws, create).await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::PrivateChannel { room: sams.id() }
    );
    assert!(matches!(
        open_with(&mut sam, &sams, None).await,
        RoomEvent::Opened { .. }
    ));
    list_as(&mut sam, &sam_secret, &sams, "General", None).await;
    turned_down(
        &mut sam,
        &sams.id(),
        "list_channel",
        "Only the server's Admins and Owners can put a channel on this server's public list.",
    )
    .await;

    // An admin and an owner may do both.
    let mut ana = connect(&server.url, "Ana").await;
    plain_channel(&mut ana, "Lobby").await;
    assert!(channel_limits(&mut ana.ws).await.0.allowed);
    plain_channel(&mut kim, "Yard").await;
    let anas = RoomKey::random();
    let (ana_secret, create) = own("ana@example.org", &anas, owner_key(&mut ana).await);
    send_room(&mut ana.ws, create).await;
    assert_eq!(
        recv_room(&mut ana.ws).await,
        RoomEvent::PrivateChannel { room: anas.id() }
    );
    assert!(matches!(
        open_with(&mut ana, &anas, None).await,
        RoomEvent::Opened { .. }
    ));
    list_as(&mut ana, &ana_secret, &anas, "General", None).await;
    assert!(matches!(
        answer(&mut ana).await,
        RoomEvent::ChannelListed {
            listing: Some(_),
            ..
        }
    ));

    // The same value keeps invite-only channels to them.
    admin_done(
        &mut kim.ws,
        set(SettingsChange {
            private_channels: Some(ChannelMakers::Admins),
            ..Default::default()
        }),
    )
    .await;
    let (_, create) = own(
        "sam@example.org",
        &RoomKey::random(),
        owner_key(&mut sam).await,
    );
    send_room(&mut sam.ws, create).await;
    error_saying(
        &mut sam.ws,
        "Only the server's Admins and Owners can create invite-only channels here.",
    )
    .await;
    assert!(!channel_limits(&mut sam.ws).await.1.allowed);
    let more = RoomKey::random();
    let (_, create) = own("ana@example.org", &more, owner_key(&mut ana).await);
    send_room(&mut ana.ws, create).await;
    assert_eq!(
        recv_room(&mut ana.ws).await,
        RoomEvent::PrivateChannel { room: more.id() }
    );
    let kims = RoomKey::random();
    let (_, create) = own("kim@example.org", &kims, owner_key(&mut kim).await);
    send_room(&mut kim.ws, create).await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::PrivateChannel { room: kims.id() }
    );
}

/// Invite-only channels come from a pool of each account's own, apart
/// from the public ones. The staff have no limit, an admin gives one
/// account its own number, and a deleted channel frees its slot.
#[tokio::test]
async fn invite_only_channels_come_from_each_accounts_pool() {
    let server = start().await;
    server.db.set_owner("Kim", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    admin_state(&mut kim.ws).await;
    admin_done(
        &mut kim.ws,
        AdminRequest::SetSettings {
            change: SettingsChange {
                private_channels_per_account: Some(2),
                ..Default::default()
            },
        },
    )
    .await;
    let mut sam = connect(&server.url, "Sam").await;
    let full = "You have 2 invite-only channels, the most this server allows one account. Deleting one frees a slot.";
    // What Sam makes, by the room ids.
    let mut made = Vec::new();
    async fn make(db: &Db, person: &mut Person) -> Result<String, String> {
        let (admin, key) = (ChannelAdmin::local(db).await, RoomKey::random());
        send_room(
            &mut person.ws,
            RoomRequest::PrivateChannelCreate {
                auth_key: key.auth_key(),
                federated: false,
                room: key.id(),
                roster: admin.first(&key.id()),
                rules: None,
            },
        )
        .await;
        match recv_room(&mut person.ws).await {
            RoomEvent::PrivateChannel { room } => Ok(room),
            RoomEvent::Error { message, .. } => Err(message),
            other => panic!("{other:?}"),
        }
    }
    for _ in 0..2 {
        made.push(make(&server.db, &mut sam).await.unwrap());
    }
    assert_eq!(make(&server.db, &mut sam).await.unwrap_err(), full);
    let (public, private) = channel_limits(&mut sam.ws).await;
    assert_eq!((private.allowed, private.used, private.most), (true, 2, 2));
    // Public channels are counted apart, and have no limit here.
    assert_eq!((public.used, public.most), (0, 0));
    plain_channel(&mut sam, "Open").await;
    assert_eq!(channel_limits(&mut sam.ws).await.0.used, 1);
    assert_eq!(make(&server.db, &mut sam).await.unwrap_err(), full);
    // What others made does not count in his pool, and the staff have
    // no limit.
    for _ in 0..3 {
        make(&server.db, &mut kim).await.unwrap();
    }
    let (_, staff) = channel_limits(&mut kim.ws).await;
    assert_eq!((staff.used, staff.most), (3, 0));
    assert_eq!(channel_limits(&mut sam.ws).await.1.used, 2);
    // An admin gives his account its own number.
    let said = admin_done(
        &mut kim.ws,
        AdminRequest::SetPrivateChannels {
            name: "Sam".into(),
            most: Some(3),
        },
    )
    .await;
    let _ = said;
    made.push(make(&server.db, &mut sam).await.unwrap());
    assert_eq!(
        make(&server.db, &mut sam).await.unwrap_err(),
        "You have 3 invite-only channels, the most this server allows one account. Deleting one frees a slot."
    );
    assert_eq!(channel_limits(&mut sam.ws).await.1.most, 3);
    // Back on the server's number, he is over it until he deletes two.
    admin_done(
        &mut kim.ws,
        AdminRequest::SetPrivateChannels {
            name: "Sam".into(),
            most: None,
        },
    )
    .await;
    assert_eq!(channel_limits(&mut sam.ws).await.1.most, 2);
    assert!(make(&server.db, &mut sam).await.is_err());
    server.db.close_channel(&made[0]).await.unwrap().unwrap();
    assert!(make(&server.db, &mut sam).await.is_err());
    server.db.close_channel(&made[1]).await.unwrap().unwrap();
    assert_eq!(channel_limits(&mut sam.ws).await.1.used, 1);
    make(&server.db, &mut sam).await.unwrap();
    // Only admins and owners set it, for accounts of this server, and
    // it is on the record.
    server.db.set_moderator("Ana", true).await.unwrap();
    let mut ana = connect(&server.url, "Ana").await;
    admin_state(&mut ana.ws).await;
    admin_says_no(
        &mut ana.ws,
        AdminRequest::SetPrivateChannels {
            name: "Sam".into(),
            most: Some(9),
        },
        "",
    )
    .await;
    admin_says_no(
        &mut kim.ws,
        AdminRequest::SetPrivateChannels {
            name: "sam@example.net".into(),
            most: Some(9),
        },
        "sam@example.net is on another server.",
    )
    .await;
    // As with every other action on an account, nobody sets it for
    // themself or for one of the staff at their own level or above.
    admin_says_no(
        &mut kim.ws,
        AdminRequest::SetPrivateChannels {
            name: "Kim".into(),
            most: Some(9),
        },
        "You cannot set the number of invite-only channels of your own account.",
    )
    .await;
    let record = server.db.audit_about("Sam@example.org", 10).await.unwrap();
    let steps: Vec<_> = record
        .iter()
        .map(|e| (e.action.as_str(), e.detail.as_str()))
        .collect();
    let did = "set how many invite-only channels there can be for";
    assert!(steps.contains(&(did, "3")), "{steps:?}");
    assert!(steps.contains(&(did, "the server's number")), "{steps:?}");
}

// --- join tickets ----------------------------------------------------------

/// Opens the room of `key` with `ticket`, and gives the server's
/// answer. With a ticket, the account signs for it as a device does:
/// for a ticket that is no guest pass and is not listen-only.
async fn open_with(
    person: &mut Person,
    key: &RoomKey,
    ticket: Option<&hermod_proto::JoinTicket>,
) -> RoomEvent {
    let accept = match ticket {
        Some(ticket) => {
            if person.secret.is_none() {
                with_identity(person).await;
            }
            person.accept(key, ticket, 0, false)
        }
        None => None,
    };
    open_signed(person, key, accept).await
}

/// What a guest's device signs to join the room of `key` with guest
/// pass `ticket`, which the link says lasts `seconds`: `secret` is the
/// account's, at `address`.
fn guest_accept(
    key: &RoomKey,
    ticket: &hermod_proto::JoinTicket,
    secret: &AccountSecret,
    address: &str,
    seconds: u32,
) -> hermod_proto::JoinAccept {
    let at = u64::try_from(hermod_server::history::now()).unwrap();
    secret.sign_join_accept(&key.id(), address, ticket, seconds, false, at)
}

/// Opens the room of `key` with guest pass `ticket`, signed for as the
/// guest's device signs for it.
async fn open_as_guest(
    person: &mut Person,
    key: &RoomKey,
    ticket: &hermod_proto::JoinTicket,
    (secret, address): (&AccountSecret, &str),
    seconds: u32,
) -> RoomEvent {
    let accept = guest_accept(key, ticket, secret, address, seconds);
    open_signed(person, key, Some(accept)).await
}

/// Opens the room of `key` with listen-only `ticket`, signed for as
/// the device signs for it.
async fn open_to_listen(
    person: &mut Person,
    key: &RoomKey,
    ticket: &hermod_proto::JoinTicket,
) -> RoomEvent {
    if person.secret.is_none() {
        with_identity(person).await;
    }
    let accept = person.accept(key, ticket, 0, true);
    open_signed(person, key, accept).await
}

/// Publishes an identity key for `person`'s account, and gives its
/// secret.
async fn with_identity(person: &mut Person) -> AccountSecret {
    let secret = AccountSecret::generate();
    send(
        &mut person.ws,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
            device: None,
            device_list: None,
        },
    )
    .await;
    wait_for(&mut person.ws, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;
    person.secret = Some(secret.clone());
    secret
}

/// `request`, a `create_ticket`, signed as the device of one of the
/// channel's staff signs it, for the account at `by`: over the room,
/// the maker, the ticket's hash, every one of its terms and the time.
fn staff_signed(admin: &ChannelAdmin, by: &str, request: RoomRequest) -> RoomRequest {
    let RoomRequest::CreateTicket {
        room,
        hash,
        key,
        label,
        expires_in,
        uses,
        guest,
        listener,
        ..
    } = request
    else {
        panic!("not a create_ticket");
    };
    let terms = hermod_proto::TicketTerms {
        label: label.clone(),
        expires_in,
        uses,
        guest,
        listener,
    };
    // Terms no ticket can have are refused whatever signs them.
    let terms = terms.clone().checked().unwrap_or(terms);
    let made = u64::try_from(hermod_server::history::now()).unwrap();
    let record = admin.0.sign_ticket(&room, by, (&hash, &key), &terms, made);
    RoomRequest::CreateTicket {
        made,
        signature: record.signature,
        room,
        hash,
        key,
        label,
        expires_in,
        uses,
        guest,
        listener,
    }
}

/// Opens the room of `key` with `ticket` and with `accept`, what the
/// device signed for the ticket, as they are.
async fn open_signed(
    person: &mut Person,
    key: &RoomKey,
    accept: Option<hermod_proto::JoinAccept>,
) -> RoomEvent {
    send_room(
        &mut person.ws,
        RoomRequest::Open {
            hub: None,
            at: None,
            room: key.id(),
            auth_key: key.auth_key(),
            proof: key.prove(&person.challenge),
            watch: None,
            accept,
            keep: None,
        },
    )
    .await;
    answer(person).await
}

/// The next event that is not about others coming and going.
async fn answer(person: &mut Person) -> RoomEvent {
    loop {
        match recv_room(&mut person.ws).await {
            RoomEvent::Joined { .. } | RoomEvent::Left { .. } => {}
            event => return event,
        }
    }
}

/// A `create_ticket` for `ticket`, with the time and the signature of
/// `signed` if there is one.
fn create_ticket(
    key: &RoomKey,
    ticket: &hermod_proto::JoinTicket,
    uses: Option<u32>,
    signed: Option<(u64, Vec<u8>)>,
) -> RoomRequest {
    let (made, signature) = match signed {
        Some((made, signature)) => (made, signature),
        None => (0, Vec::new()),
    };
    RoomRequest::CreateTicket {
        room: key.id(),
        hash: ticket.hash().to_vec(),
        key: ticket.key(),
        label: None,
        expires_in: None,
        uses,
        guest: None,
        listener: false,
        made,
        signature,
    }
}

/// A channel's key alone lets nobody new into an invite-only channel:
/// a new member needs a join ticket the channel's server knows, which
/// has a use left and has not ended. Members come back without one.
/// Admins list and revoke tickets, and can keep the making of them to
/// the staff.
#[tokio::test]
async fn an_invite_only_channel_takes_new_members_only_with_a_ticket() {
    use hermod_proto::moderation::Policy;
    use hermod_proto::{JoinTicket, TicketRefusal};
    let server = start().await;
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut bo = connect(&server.url, "Bo").await;
    let admin = ChannelAdmin::local(&server.db).await;
    let key = RoomKey::random();
    let room = key.id();
    private_channel(&mut kim, &key, &admin).await;
    let refused_as = |why| RoomEvent::TicketRefused {
        room: room.clone(),
        why,
    };
    let opened = |event: RoomEvent| matches!(event, RoomEvent::Opened { .. });

    // Whoever made the channel opens it without a ticket.
    assert!(opened(open_with(&mut kim, &key, None).await));
    // The key alone, or with a ticket nobody made, lets Sam in nowhere.
    assert_eq!(
        open_with(&mut sam, &key, None).await,
        refused_as(TicketRefusal::Needed)
    );
    assert_eq!(
        open_with(&mut sam, &key, Some(&JoinTicket::random())).await,
        refused_as(TicketRefusal::Unknown)
    );

    // Kim makes a ticket for one account, with a label, that ends.
    let one = JoinTicket::random();
    send_room(
        &mut kim.ws,
        RoomRequest::CreateTicket {
            room: room.clone(),
            hash: one.hash().to_vec(),
            key: one.key(),
            label: Some(" Choir ".into()),
            expires_in: Some(3600),
            uses: Some(1),
            guest: None,
            listener: false,
            made: 0,
            signature: Vec::new(),
        },
    )
    .await;
    let RoomEvent::TicketCreated {
        id: first, hash, ..
    } = answer(&mut kim).await
    else {
        panic!("no ticket");
    };
    assert_eq!(hash, one.hash());
    // The ticket's hash is not the ticket. Whoever knows the hash, as
    // every server on the way does, and signs for it with the account's
    // own key, is not let in: the second signature is the ticket's, and
    // only the ticket makes it. No use is counted.
    let bo_keys = with_identity(&mut bo).await;
    let now = u64::try_from(hermod_server::history::now()).unwrap();
    let guessed = JoinTicket::random();
    let signed = bo_keys.sign_join_accept(&room, "bo@example.org", &guessed, 0, false, now);
    for forged in [
        // Proved with another ticket.
        hermod_proto::JoinAccept {
            ticket: one.hash().to_vec(),
            ..signed.clone()
        },
        // The account's own signature, twice.
        hermod_proto::JoinAccept {
            ticket: one.hash().to_vec(),
            proof: signed.signature.clone(),
            ..signed.clone()
        },
        // No proof at all.
        hermod_proto::JoinAccept {
            ticket: one.hash().to_vec(),
            proof: Vec::new(),
            ..signed.clone()
        },
    ] {
        assert_eq!(
            open_signed(&mut bo, &key, Some(forged)).await,
            refused_as(TicketRefusal::Unknown)
        );
    }
    assert_eq!(
        server.db.tickets(&room, None).await.unwrap()[0].uses_left,
        Some(1)
    );
    // What is no ticket is refused: a hash of the wrong length, no uses,
    // no time, a label that is too long or has a line break.
    let other = JoinTicket::random();
    let shaped = |hash: Vec<u8>, label: Option<&str>, expires_in, uses| RoomRequest::CreateTicket {
        room: room.clone(),
        hash,
        key: other.key(),
        label: label.map(str::to_string),
        expires_in,
        uses,
        guest: None,
        listener: false,
        made: 0,
        signature: Vec::new(),
    };
    let long = "x".repeat(65);
    // Each is refused with what is wrong with it.
    let (uses, lasts, label) = (
        "at least 1 person and at most 100,000",
        "at most 366 days",
        "at most 64 characters, on one line",
    );
    for (bad, says) in [
        (shaped(vec![1; 16], None, None, None), "cannot be made"),
        (shaped(other.hash().to_vec(), None, None, Some(0)), uses),
        (
            shaped(other.hash().to_vec(), None, None, Some(100_001)),
            uses,
        ),
        (shaped(other.hash().to_vec(), None, Some(0), None), lasts),
        (
            shaped(other.hash().to_vec(), None, Some(367 * 86400), None),
            lasts,
        ),
        (
            shaped(other.hash().to_vec(), Some(&long), None, None),
            label,
        ),
        (
            shaped(other.hash().to_vec(), Some("two\nlines"), None, None),
            label,
        ),
    ] {
        send_room(&mut kim.ws, bad).await;
        refused(&mut kim.ws, &room, "create_ticket", says).await;
    }
    // The same ticket is not made twice.
    send_room(&mut kim.ws, create_ticket(&key, &one, None, None)).await;
    refused(&mut kim.ws, &room, "create_ticket", "open invite links").await;
    // Nor by someone who has not the channel open, or for a room that
    // is no invite-only channel.
    send_room(&mut sam.ws, create_ticket(&key, &other, None, None)).await;
    refused(&mut sam.ws, &room, "create_ticket", "you have open").await;
    let talk = RoomKey::random();
    sam.open(&talk).await;
    send_room(&mut sam.ws, create_ticket(&talk, &other, None, None)).await;
    refused(
        &mut sam.ws,
        &talk.id(),
        "create_ticket",
        "invite-only channel",
    )
    .await;

    // Sam joins with it, which takes its one use: Ana comes too late.
    assert!(opened(open_with(&mut sam, &key, Some(&one)).await));
    assert_eq!(
        open_with(&mut ana, &key, Some(&one)).await,
        refused_as(TicketRefusal::UsedUp)
    );
    // Sam is a member now, and comes back without a ticket, or with the
    // one that is used up.
    for ticket in [None, Some(&one)] {
        send_room(&mut sam.ws, RoomRequest::Leave { room: room.clone() }).await;
        assert!(opened(open_with(&mut sam, &key, ticket).await));
    }
    // A ticket that ended lets nobody in.
    let late = JoinTicket::random();
    let past = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 1;
    // Written as the server keeps a ticket it took: with the record
    // its maker signed, which has the ticket's key.
    let record = AccountSecret::generate().sign_ticket(
        &room,
        "kim@example.org",
        (&late.hash(), &late.key()),
        &hermod_proto::TicketTerms::default(),
        0,
    );
    server
        .db
        .create_pass(
            &room,
            &late.hash(),
            "kim@example.org",
            None,
            Some(past),
            None,
            hermod_server::db::TicketPass::default(),
            Some(&record),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        open_with(&mut ana, &key, Some(&late)).await,
        refused_as(TicketRefusal::Expired)
    );

    // Any member makes tickets. Each lists their own; an admin, who
    // signs, lists them all, with who made each and what is left.
    let sams = JoinTicket::random();
    send_room(&mut sam.ws, create_ticket(&key, &sams, Some(5), None)).await;
    let RoomEvent::TicketCreated { id: second, .. } = answer(&mut sam).await else {
        panic!("no ticket");
    };
    let kims = JoinTicket::random();
    send_room(&mut kim.ws, create_ticket(&key, &kims, None, None)).await;
    let RoomEvent::TicketCreated { id: third, .. } = answer(&mut kim).await else {
        panic!("no ticket");
    };
    assert!(first < second && second < third);
    send_room(
        &mut sam.ws,
        RoomRequest::ListTickets {
            room: room.clone(),
            signature: None,
        },
    )
    .await;
    let RoomEvent::Tickets { tickets, .. } = answer(&mut sam).await else {
        panic!("no list");
    };
    assert_eq!(tickets.len(), 1, "{tickets:?}");
    assert_eq!(tickets[0].id, second);
    assert!(tickets[0].by.eq_ignore_ascii_case("sam@example.org"));
    assert_eq!((tickets[0].uses_left, tickets[0].used), (Some(5), 0));
    send_room(
        &mut kim.ws,
        RoomRequest::ListTickets {
            room: room.clone(),
            signature: Some(admin.sign_action(
                &kim.challenge,
                &room,
                hermod_proto::TICKET_LIST_ACTION,
            )),
        },
    )
    .await;
    let RoomEvent::Tickets { tickets, .. } = answer(&mut kim).await else {
        panic!("no list");
    };
    // The one that is used up is not among them.
    let ids: Vec<u64> = tickets.iter().map(|t| t.id).collect();
    assert_eq!(ids, [second, third], "{tickets:?}");
    assert_eq!(tickets[1].expires_at, None);

    // Sam revokes his own, and not Kim's. An admin revokes anyone's.
    let revoke = |id, signature| RoomRequest::RevokeTicket {
        room: room.clone(),
        id,
        signature,
    };
    send_room(&mut sam.ws, revoke(third, None)).await;
    refused(&mut sam.ws, &room, "revoke_ticket", "no such invite link").await;
    send_room(&mut sam.ws, revoke(second, None)).await;
    assert_eq!(
        answer(&mut sam).await,
        RoomEvent::TicketsRevoked {
            room: room.clone(),
            count: 1
        }
    );
    assert_eq!(
        open_with(&mut ana, &key, Some(&sams)).await,
        refused_as(TicketRefusal::Unknown)
    );
    let again = JoinTicket::random();
    send_room(&mut sam.ws, create_ticket(&key, &again, None, None)).await;
    let RoomEvent::TicketCreated { id: fourth, .. } = answer(&mut sam).await else {
        panic!("no ticket");
    };
    let signed = admin.sign_action(
        &kim.challenge,
        &room,
        &hermod_proto::ticket_revoke_action(fourth),
    );
    // A signature for another ticket revokes nothing of someone else's.
    send_room(&mut kim.ws, revoke(third + 100, Some(signed.clone()))).await;
    refused(&mut kim.ws, &room, "revoke_ticket", "no such invite link").await;
    send_room(&mut kim.ws, revoke(fourth, Some(signed))).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::TicketsRevoked { count: 1, .. }
    ));

    // Revoking them all is for admins. It changes no key, bans nobody,
    // and leaves the members where they are.
    let all = |signature| RoomRequest::RevokeTickets {
        room: room.clone(),
        signature,
    };
    send_room(&mut sam.ws, all(vec![0; 64])).await;
    refused(&mut sam.ws, &room, "revoke_tickets", "Admins and Owners").await;
    let signed = admin.sign_action(
        &kim.challenge,
        &room,
        hermod_proto::TICKET_REVOKE_ALL_ACTION,
    );
    send_room(&mut kim.ws, all(signed)).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::TicketsRevoked { count: 1, .. }
    ));
    assert_eq!(
        open_with(&mut ana, &key, Some(&kims)).await,
        refused_as(TicketRefusal::Unknown)
    );
    send_room(&mut sam.ws, RoomRequest::Leave { room: room.clone() }).await;
    assert!(opened(open_with(&mut sam, &key, None).await));

    // The channel's admins keep invitations to its staff: a member's
    // ticket is refused, and one of the staff's needs their signature.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&Policy {
                room: room.clone(),
                version: 1,
                private: true,
                no_member_invites: true,
                ..Policy::default()
            }),
        },
    )
    .await;
    loop {
        if let RoomEvent::ChannelChanged { .. } = recv_room(&mut sam.ws).await {
            break;
        }
    }
    let staff_only = JoinTicket::random();
    send_room(&mut sam.ws, create_ticket(&key, &staff_only, None, None)).await;
    refused(
        &mut sam.ws,
        &room,
        "create_ticket",
        "Only this channel's staff",
    )
    .await;
    loop {
        if let RoomEvent::ChannelChanged { .. } = recv_room(&mut kim.ws).await {
            break;
        }
    }
    send_room(&mut kim.ws, create_ticket(&key, &staff_only, None, None)).await;
    refused(
        &mut kim.ws,
        &room,
        "create_ticket",
        "Only this channel's staff",
    )
    .await;
    // A ticket nobody signed is refused whoever sends it.
    send_room_as_is(&mut kim.ws, create_ticket(&key, &staff_only, None, None)).await;
    refused(&mut kim.ws, &room, "create_ticket", "cannot be made").await;
    // Signed by the staff's key for another ticket, it is no staff
    // member's signature for this one. Nor is one for this ticket with
    // other terms, in another account's name, or made at another time:
    // the device signs how many a ticket lets in, and the rest of it,
    // with its hash, its maker and the time.
    let two = hermod_proto::TicketTerms {
        uses: Some(2),
        ..Default::default()
    };
    let now = u64::try_from(hermod_server::history::now()).unwrap();
    let sign = |by: &str, hash: &[u8], terms: &hermod_proto::TicketTerms, made: u64| {
        admin
            .0
            .sign_ticket(&room, by, (hash, &staff_only.key()), terms, made)
            .signature
    };
    let kim_is = "kim@example.org";
    let only_staff = "Only this channel's staff";
    for (by, hash, terms, made) in [
        (kim_is, other.hash(), two.clone(), now),
        (
            kim_is,
            staff_only.hash(),
            hermod_proto::TicketTerms::default(),
            now,
        ),
        (
            kim_is,
            staff_only.hash(),
            hermod_proto::TicketTerms {
                uses: Some(1),
                ..Default::default()
            },
            now,
        ),
        (
            kim_is,
            staff_only.hash(),
            hermod_proto::TicketTerms {
                listener: true,
                ..two.clone()
            },
            now,
        ),
        ("sam@example.org", staff_only.hash(), two.clone(), now),
        (kim_is, staff_only.hash(), two.clone(), now - 1),
    ] {
        let wrong = sign(by, &hash, &terms, made);
        send_room(
            &mut kim.ws,
            create_ticket(&key, &staff_only, Some(2), Some((now, wrong))),
        )
        .await;
        refused(&mut kim.ws, &room, "create_ticket", only_staff).await;
    }
    // Signed long ago, it is refused for its time, whoever signed it.
    let old = now - 2 * hermod_proto::TICKET_MADE_SKEW;
    let late = sign(kim_is, &staff_only.hash(), &two, old);
    send_room(
        &mut kim.ws,
        create_ticket(&key, &staff_only, Some(2), Some((old, late))),
    )
    .await;
    refused(
        &mut kim.ws,
        &room,
        "create_ticket",
        "signed at another time",
    )
    .await;
    let signed = sign(kim_is, &staff_only.hash(), &two, now);
    send_room(
        &mut kim.ws,
        create_ticket(&key, &staff_only, Some(2), Some((now, signed))),
    )
    .await;
    let made = answer(&mut kim).await;
    assert!(matches!(made, RoomEvent::TicketCreated { .. }), "{made:?}");
    // Two come for its two uses at once, and both get in; a third does
    // not.
    let (a, b) = tokio::join!(
        open_with(&mut ana, &key, Some(&staff_only)),
        open_with(&mut bo, &key, Some(&staff_only))
    );
    assert!(opened(a) && opened(b));

    // Nothing of a ticket is in the record of what the staff did, and
    // the table of tickets has hashes, not tickets.
    assert!(server.db.audit_list(0).await.unwrap().is_empty());
}

/// What a join with a ticket was signed with reaches the members'
/// devices, which decide by it and not by this server's word: the
/// ticket as its maker signed it goes to the one who joins, whose
/// device shows it in the encrypted group, and what the joiner signed
/// goes with the joiner's changes to the group. A ticket ends with its
/// maker's place in the channel.
#[tokio::test]
async fn a_join_with_a_ticket_carries_what_the_members_devices_check() {
    use hermod_proto::moderation::Policy;
    use hermod_proto::{JoinTicket, RoomCommit, TicketRefusal};
    let server = start().await;
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut bo = connect(&server.url, "Bo").await;
    let admin = ChannelAdmin::local(&server.db).await;
    let key = RoomKey::random();
    let room = key.id();
    private_channel(&mut kim, &key, &admin).await;
    // Whoever made the channel came with no ticket, and is shown none.
    assert!(matches!(
        open_with(&mut kim, &key, None).await,
        RoomEvent::Opened { ticket: None, .. }
    ));
    start_group(&mut kim, &key).await;
    let created = |event: RoomEvent| match event {
        RoomEvent::TicketCreated { .. } => {}
        other => panic!("expected a ticket, got {other:?}"),
    };
    let kims = JoinTicket::random();
    send_room(
        &mut kim.ws,
        staff_signed(
            &admin,
            "kim@example.org",
            create_ticket(&key, &kims, None, None),
        ),
    )
    .await;
    created(answer(&mut kim).await);

    // Sam joins with it, and is handed the ticket as Kim signed it: by
    // the key the staff list has, for this room, with its terms.
    let shown = |event: RoomEvent| match event {
        RoomEvent::Opened { ticket, .. } => ticket,
        other => panic!("expected opened, got {other:?}"),
    };
    let record = shown(open_with(&mut sam, &key, Some(&kims)).await).expect("the ticket");
    assert!(record.holds(&room, &admin.public()));
    assert!(!record.holds("another room", &admin.public()));
    assert_eq!(
        (record.by.as_str(), record.hash.as_slice()),
        ("kim@example.org", kims.hash().as_slice())
    );
    // Another open of Sam's is handed it again: every device of his
    // shows it when it comes into the group.
    send_room(&mut sam.ws, RoomRequest::Leave { room: room.clone() }).await;
    assert_eq!(
        shown(open_with(&mut sam, &key, None).await),
        Some(record.clone())
    );

    // Sam's device comes into the group. What he signed to join goes
    // with that change to every member, and it fits the ticket.
    let commit = |epoch: u64, data: &[u8]| RoomRequest::Commit {
        room: room.clone(),
        epoch,
        commit: data.to_vec(),
        group_info: b"group info".to_vec(),
        dues: Vec::new(),
    };
    let committed = |e: &RoomEvent| matches!(e, RoomEvent::Committed { .. });
    send_room(&mut sam.ws, commit(0, b"sam joins")).await;
    let RoomEvent::Committed {
        accept: Some(accept),
        ..
    } = wait_room(&mut kim.ws, committed).await
    else {
        panic!("a join with no signature");
    };
    let sams_key = sam.secret.as_ref().unwrap().identity_info().identity_key;
    assert!(accept.holds(&room, &sams_key));
    assert!(record.fits(&accept));
    assert_eq!(accept.address, sam.address());
    // A change of Kim's, who joined with no ticket, has nothing with
    // it.
    send_room(&mut kim.ws, commit(1, b"kim renews")).await;
    assert!(matches!(
        wait_room(&mut sam.ws, committed).await,
        RoomEvent::Committed { accept: None, .. }
    ));
    // A device that catches up later is given the same.
    send_room(
        &mut kim.ws,
        RoomRequest::Fetch {
            room: room.clone(),
            from_epoch: Some(0),
        },
    )
    .await;
    let RoomEvent::State { commits, .. } =
        wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::State { .. })).await
    else {
        unreachable!();
    };
    assert_eq!(
        commits,
        [
            RoomCommit {
                epoch: 0,
                commit: b"sam joins".to_vec(),
                accept: Some(accept),
            },
            RoomCommit {
                epoch: 1,
                commit: b"kim renews".to_vec(),
                accept: None,
            },
        ]
    );

    // Sam makes a ticket and leaves the channel: his ticket goes with
    // him, and lets nobody in.
    let sams = JoinTicket::random();
    send_room(&mut sam.ws, create_ticket(&key, &sams, None, None)).await;
    created(answer(&mut sam).await);
    send_room(
        &mut sam.ws,
        RoomRequest::LeaveChannel {
            room: room.clone(),
            leave: None,
        },
    )
    .await;
    let refused_as = |why| RoomEvent::TicketRefused {
        room: room.clone(),
        why,
    };
    assert_eq!(
        open_with(&mut ana, &key, Some(&sams)).await,
        refused_as(TicketRefusal::Unknown)
    );
    // Ana joins with Kim's, and makes one. The channel bans her: her
    // ticket lets nobody in either. Kim's still does.
    assert!(shown(open_with(&mut ana, &key, Some(&kims)).await).is_some());
    let anas = JoinTicket::random();
    send_room(&mut ana.ws, create_ticket(&key, &anas, None, None)).await;
    created(answer(&mut ana).await);
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&Policy {
                room: room.clone(),
                version: 1,
                private: true,
                banned: vec!["ana@example.org".into()],
                ..Policy::default()
            }),
        },
    )
    .await;
    wait_room(&mut kim.ws, |e| {
        matches!(e, RoomEvent::ChannelChanged { .. })
    })
    .await;
    assert_eq!(
        open_with(&mut bo, &key, Some(&anas)).await,
        refused_as(TicketRefusal::Unknown)
    );
    assert!(shown(open_with(&mut bo, &key, Some(&kims)).await).is_some());
}

/// Two accounts that come at once with a ticket's last use: one gets in.
#[tokio::test]
async fn the_last_use_of_a_ticket_lets_one_account_in() {
    use hermod_proto::{JoinTicket, TicketRefusal};
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    private_channel(&mut kim, &key, &ChannelAdmin::local(&server.db).await).await;
    kim.open(&key).await;
    for round in 0..2 {
        // Two who are not members yet, each round.
        let names = [format!("Racer{round}a"), format!("Racer{round}b")];
        for name in &names {
            server.db.create_user(name, PASSWORD).await.unwrap();
        }
        let mut sam = connect(&server.url, &names[0]).await;
        let mut ana = connect(&server.url, &names[1]).await;
        let ticket = JoinTicket::random();
        send_room(&mut kim.ws, create_ticket(&key, &ticket, Some(1), None)).await;
        assert!(matches!(
            answer(&mut kim).await,
            RoomEvent::TicketCreated { .. }
        ));
        let (a, b) = tokio::join!(
            open_with(&mut sam, &key, Some(&ticket)),
            open_with(&mut ana, &key, Some(&ticket))
        );
        let got_in = |e: &RoomEvent| matches!(e, RoomEvent::Opened { .. });
        assert!(got_in(&a) != got_in(&b), "{a:?} {b:?}");
        let other = if got_in(&a) { b } else { a };
        assert_eq!(
            other,
            RoomEvent::TicketRefused {
                room: key.id(),
                why: TicketRefusal::UsedUp
            }
        );
    }
}

#[tokio::test]
async fn a_kick_from_an_invite_only_channel_ends_the_membership() {
    use hermod_proto::{JoinTicket, TicketRefusal};
    let server = start().await;
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut bo = connect(&server.url, "Bo").await;
    let admin = ChannelAdmin::local(&server.db).await;
    let key = RoomKey::random();
    let room = key.id();
    private_channel(&mut kim, &key, &admin).await;
    kim.open(&key).await;
    let opened = |event: &RoomEvent| matches!(event, RoomEvent::Opened { .. });
    let refused_as = |why| RoomEvent::TicketRefused {
        room: room.clone(),
        why,
    };
    let link = |uses| {
        let ticket = JoinTicket::random();
        let request = staff_signed(
            &admin,
            "kim@example.org",
            create_ticket(&key, &ticket, Some(uses), None),
        );
        (ticket, request)
    };
    let kick = |who: &str| RoomRequest::Kick {
        room: room.clone(),
        action: admin.kick(&room, who),
    };

    // A link for many. Sam and Ana join with it, and each is handed
    // the ticket and what its own account signed for it.
    let (many, request) = link(10);
    send_room(&mut kim.ws, request).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::TicketCreated { .. }
    ));
    match open_with(&mut sam, &key, Some(&many)).await {
        RoomEvent::Opened {
            ticket: Some(record),
            accept: Some(accept),
            ..
        } => {
            assert!(record.fits(&accept));
            assert_eq!(accept.address, sam.address());
        }
        other => panic!("expected opened with a ticket, got {other:?}"),
    }
    assert!(opened(&open_with(&mut ana, &key, Some(&many)).await));
    // Sam makes a link of his own.
    let sams = JoinTicket::random();
    send_room(&mut sam.ws, create_ticket(&key, &sams, Some(10), None)).await;
    assert!(matches!(
        answer(&mut sam).await,
        RoomEvent::TicketCreated { .. }
    ));

    // Kim kicks Sam, who is connected: he is put out, and is no member.
    send_room(&mut kim.ws, kick("sam@example.org")).await;
    assert_eq!(
        next_room_news(&mut sam.ws).await,
        RoomEvent::Kicked { room: room.clone() }
    );
    assert_eq!(
        open_with(&mut sam, &key, None).await,
        refused_as(TicketRefusal::Needed)
    );
    // The link he joined with lets him in no more, though it has uses
    // left, and takes no use for it.
    assert_eq!(
        open_with(&mut sam, &key, Some(&many)).await,
        refused_as(TicketRefusal::UsedUp)
    );
    // The link he made ended with his place.
    assert_eq!(
        open_with(&mut bo, &key, Some(&sams)).await,
        refused_as(TicketRefusal::Unknown)
    );
    // The first link still lets someone new in.
    assert!(opened(&open_with(&mut bo, &key, Some(&many)).await));

    // Ana is not connected to the channel when she is kicked. She is
    // no member either when she comes back.
    send_room(&mut ana.ws, RoomRequest::Leave { room: room.clone() }).await;
    drain(&mut kim.ws).await;
    send_room(&mut kim.ws, kick("Ana@Example.Org")).await;
    // Kicking whoever is not there is no error.
    send_room(&mut kim.ws, kick("nobody@example.org")).await;
    drain(&mut kim.ws).await;
    assert_eq!(
        open_with(&mut ana, &key, None).await,
        refused_as(TicketRefusal::Needed)
    );

    // A new link lets Sam back in.
    let (new, request) = link(1);
    send_room(&mut kim.ws, request).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::TicketCreated { .. }
    ));
    assert!(opened(&open_with(&mut sam, &key, Some(&new)).await));
    assert!(opened(&open_with(&mut sam, &key, None).await));
}

/// Like [`refused`], past what is said of others coming and going.
async fn turned_down(person: &mut Person, room: &str, request: &str, says: &str) {
    match answer(person).await {
        RoomEvent::Error {
            room: Some(r),
            request: Some(q),
            message,
        } if r == room && q == request && message.contains(says) => {}
        other => panic!("expected {request} in {room} refused with {says:?}, got {other:?}"),
    }
}

/// Waits until `person` hears that a channel moved.
async fn moved(person: &mut Person) {
    loop {
        match recv_room(&mut person.ws).await {
            RoomEvent::Moved { .. } => return,
            RoomEvent::Error { message, .. } => panic!("the move was refused: {message}"),
            _ => {}
        }
    }
}

/// Makes `key`'s room an invite-only channel whose one Owner is Kim's
/// account, with an identity key made here, and opens it as Kim.
async fn kims_channel(kim: &mut Person, key: &RoomKey) -> AccountSecret {
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let secret = match &kim.secret {
        Some(key) => key.clone(),
        None => with_identity(kim).await,
    };
    let roster = secret.sign_roster(&NextRoster::first(&key.id()).roster(vec![Admin {
        address: "kim@example.org".into(),
        key: secret.identity_key(),
        level: Level::Owner,
    }]));
    send_room(
        &mut kim.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: key.id(),
            roster,
            rules: None,
        },
    )
    .await;
    assert_eq!(
        answer(kim).await,
        RoomEvent::PrivateChannel { room: key.id() }
    );
    assert!(matches!(
        open_with(kim, key, None).await,
        RoomEvent::Opened { .. }
    ));
    secret
}

/// Asks to put `key`'s channel on the public list as `name`, signed by
/// `secret` on `person`'s connection.
async fn list_as(
    person: &mut Person,
    secret: &AccountSecret,
    key: &RoomKey,
    name: &str,
    description: Option<&str>,
) {
    let action = hermod_proto::list_channel_action(name, description.unwrap_or_default().trim());
    let signature = secret.sign_admin_action(&person.challenge, &key.id(), &action);
    send_room(
        &mut person.ws,
        RoomRequest::ListChannel {
            room: key.id(),
            name: name.into(),
            description: description.map(str::to_string),
            signature,
        },
    )
    .await;
}

/// The server's public list, as `person` is given it.
async fn public_list(person: &mut Person) -> Vec<hermod_proto::ListedChannel> {
    send_room(&mut person.ws, RoomRequest::ChannelList { domain: None }).await;
    match answer(person).await {
        RoomEvent::ChannelList {
            domain: None,
            channels,
            more: false,
            problem: None,
        } => channels,
        other => panic!("expected the public list, got {other:?}"),
    }
}

/// What `person` is answered when asking to join `name`.
async fn ask_to_join(person: &mut Person, name: &str) -> hermod_proto::AskResult {
    ask_with(person, name, &same_token()).await
}

/// The token a device asks with in these tests, unless one says
/// another: the same each time.
fn same_token() -> hermod_proto::RequestToken {
    hermod_proto::RequestToken::from_text("AAAAAAAAAAAAAAAAAAAAAA").unwrap()
}

/// What `person` is answered when asking to join `name` with `token`,
/// which the answer to the request must carry back.
async fn ask_with(
    person: &mut Person,
    name: &str,
    token: &hermod_proto::RequestToken,
) -> hermod_proto::AskResult {
    send_room(
        &mut person.ws,
        RoomRequest::AskToJoin {
            name: name.into(),
            token: token.clone(),
        },
    )
    .await;
    match answer(person).await {
        RoomEvent::Asked {
            name: asked,
            result: Some(result),
            problem: None,
        } if asked == name => result,
        other => panic!("expected an answer to asking, got {other:?}"),
    }
}

/// The requests to join `room` that `person` is told wait, next.
async fn requests_told(person: &mut Person, room: &str) -> Vec<String> {
    match answer(person).await {
        RoomEvent::JoinRequests { room: r, waiting } if r == room => {
            waiting.into_iter().map(|w| w.from).collect()
        }
        other => panic!("expected the requests to join, got {other:?}"),
    }
}

fn listed(name: &str, description: Option<&str>, requests: bool) -> hermod_proto::ListedChannel {
    hermod_proto::ListedChannel {
        local: true,
        name: name.into(),
        description: description.map(str::to_string),
        invite_only: true,
        requests,
    }
}

fn public(name: &str) -> hermod_proto::ListedChannel {
    hermod_proto::ListedChannel {
        local: true,
        name: name.into(),
        description: None,
        invite_only: false,
        requests: false,
    }
}

async fn make_public(person: &mut Person, name: &str) {
    send_room(
        &mut person.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: name.into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut person.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
}

#[tokio::test]
async fn an_owner_puts_an_invite_only_channel_on_the_public_list_and_takes_it_off() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let key = RoomKey::random();
    let room = key.id();
    let secret = kims_channel(&mut kim, &key).await;
    let_in_as(&mut kim, &key, &secret).await;
    sam.open(&key).await;
    make_public(&mut ana, "Lobby").await;

    // The list has the server's public channels, and nothing of an
    // invite-only channel nobody listed.
    assert_eq!(public_list(&mut ana).await, [public("Lobby")]);

    // Only the channel's owner lists it: a member's signature is nobody's
    // on the staff, and so is the owner's for other words.
    let nobody = AccountSecret::generate();
    list_as(&mut sam, &nobody, &key, "General", None).await;
    turned_down(&mut sam, &room, "list_channel", "Only the channel's Owners").await;
    send_room(
        &mut kim.ws,
        RoomRequest::ListChannel {
            room: room.clone(),
            name: "General".into(),
            description: Some("Talk about everything".into()),
            signature: secret.sign_admin_action(
                &kim.challenge,
                &room,
                &hermod_proto::list_channel_action("General", "Something else"),
            ),
        },
    )
    .await;
    turned_down(&mut kim, &room, "list_channel", "Only the channel's Owners").await;
    // A channel that is not open here, or is no invite-only channel, is
    // not listed.
    let lobby = RoomKey::for_channel("Lobby", "example.org", hermod_proto::Reach::Local);
    ana.open(&lobby).await;
    list_as(&mut ana, &nobody, &lobby, "Lobby", None).await;
    turned_down(
        &mut ana,
        &lobby.id(),
        "list_channel",
        "Only an invite-only channel",
    )
    .await;
    list_as(&mut ana, &nobody, &key, "General", None).await;
    turned_down(
        &mut ana,
        &room,
        "list_channel",
        "Only an invite-only channel",
    )
    .await;

    // The name is one name on the server: a public channel's is taken,
    // and so is no name at all, and a description says only so much.
    list_as(&mut kim, &secret, &key, "lobby", None).await;
    turned_down(
        &mut kim,
        &room,
        "list_channel",
        "on this server's public list already",
    )
    .await;
    let endless = "x".repeat(200);
    for (name, says) in [
        (endless.as_str(), "longer than"),
        ("#General@example.net", "is on another server"),
    ] {
        list_as(&mut kim, &secret, &key, name, None).await;
        turned_down(&mut kim, &room, "list_channel", says).await;
    }
    let long = "x".repeat(201);
    for bad in [long.as_str(), "two\nlines"] {
        list_as(&mut kim, &secret, &key, "General", Some(bad)).await;
        turned_down(&mut kim, &room, "list_channel", "at most 200 characters").await;
    }
    assert_eq!(public_list(&mut ana).await, [public("Lobby")]);

    // Listed: everyone who has the channel open is told, and the list
    // names it with its description, as invite only.
    list_as(
        &mut kim,
        &secret,
        &key,
        "General",
        Some(" Talk about everything "),
    )
    .await;
    let told = RoomEvent::ChannelListed {
        room: room.clone(),
        listing: Some(hermod_proto::Listing {
            name: "General".into(),
            description: Some("Talk about everything".into()),
        }),
    };
    assert_eq!(answer(&mut kim).await, told);
    assert_eq!(answer(&mut sam).await, told);
    assert_eq!(
        public_list(&mut ana).await,
        [
            listed("General", Some("Talk about everything"), true),
            public("Lobby")
        ]
    );
    // Looking the name up finds it, however it is written, and says it
    // is invite only.
    send_room(
        &mut ana.ws,
        RoomRequest::ChannelFind {
            reach: None,
            name: "GENERAL".into(),
        },
    )
    .await;
    assert_eq!(
        answer(&mut ana).await,
        RoomEvent::Channel {
            local: true,
            query: "GENERAL".into(),
            name: Some("General".into()),
            created: false,
            invite_only: true,
            problem: None,
        }
    );
    // Whoever opens the channel later is told it is listed.
    let mut kim_phone = connect(&server.url, "Kim").await;
    assert!(matches!(
        open_with(&mut kim_phone, &key, None).await,
        RoomEvent::Opened { .. }
    ));
    assert_eq!(answer(&mut kim_phone).await, told);

    // The name is taken now: no public channel is made with it, and no
    // other channel is listed by it.
    send_room(
        &mut ana.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "general".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    assert_eq!(
        answer(&mut ana).await,
        RoomEvent::Channel {
            local: false,
            query: "general".into(),
            name: Some("General".into()),
            created: false,
            invite_only: true,
            problem: None,
        }
    );
    let other = RoomKey::random();
    let other_secret = kims_channel(&mut kim, &other).await;
    list_as(&mut kim, &other_secret, &other, "GENERAL", None).await;
    turned_down(
        &mut kim,
        &other.id(),
        "list_channel",
        "on this server's public list already",
    )
    .await;
    // Listing again changes the description, and may change the name.
    list_as(&mut kim, &secret, &key, "General", None).await;
    let plain = RoomEvent::ChannelListed {
        room: room.clone(),
        listing: Some(hermod_proto::Listing {
            name: "General".into(),
            description: None,
        }),
    };
    assert_eq!(answer(&mut kim).await, plain);
    assert_eq!(
        public_list(&mut ana).await,
        [listed("General", None, true), public("Lobby")]
    );

    // Only the owner takes it off the list. Then it is on no list, and
    // its name finds nothing.
    send_room(
        &mut sam.ws,
        RoomRequest::UnlistChannel {
            room: room.clone(),
            signature: nobody.sign_admin_action(
                &sam.challenge,
                &room,
                hermod_proto::UNLIST_CHANNEL_ACTION,
            ),
        },
    )
    .await;
    loop {
        match recv_room(&mut sam.ws).await {
            RoomEvent::ChannelListed { .. } | RoomEvent::Joined { .. } => {}
            RoomEvent::Error { message, .. } => {
                assert!(message.contains("Only the channel's Owners"), "{message}");
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    send_room(
        &mut kim.ws,
        RoomRequest::UnlistChannel {
            room: room.clone(),
            signature: secret.sign_admin_action(
                &kim.challenge,
                &room,
                hermod_proto::UNLIST_CHANNEL_ACTION,
            ),
        },
    )
    .await;
    assert_eq!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed {
            room: room.clone(),
            listing: None,
        }
    );
    assert_eq!(public_list(&mut ana).await, [public("Lobby")]);
    send_room(
        &mut ana.ws,
        RoomRequest::ChannelFind {
            reach: None,
            name: "General".into(),
        },
    )
    .await;
    assert_eq!(
        answer(&mut ana).await,
        RoomEvent::Channel {
            local: false,
            query: "General".into(),
            name: None,
            created: false,
            invite_only: false,
            problem: None,
        }
    );
}

#[tokio::test]
async fn listing_a_channel_follows_who_may_make_public_channels() {
    // As shipped, only the server's staff make public channels, and only
    // they put a channel on the public list.
    let server = start_as_shipped(Config {
        domain: "example.org".into(),
        ..Config::default()
    })
    .await;
    server.db.set_admin("Sam", true).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    let secret = kims_channel(&mut kim, &key).await;
    list_as(&mut kim, &secret, &key, "General", None).await;
    turned_down(
        &mut kim,
        &key.id(),
        "list_channel",
        "Only server staff can put a channel on this server's public list.",
    )
    .await;
    assert_eq!(public_list(&mut kim).await, []);

    // Sam is an admin of the server, and an owner of a channel of Sam's.
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let mut sam = connect(&server.url, "Sam").await;
    let sams = RoomKey::random();
    let sam_secret = with_identity(&mut sam).await;
    let roster = sam_secret.sign_roster(&NextRoster::first(&sams.id()).roster(vec![Admin {
        address: "sam@example.org".into(),
        key: sam_secret.identity_key(),
        level: Level::Owner,
    }]));
    send_room(
        &mut sam.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: sams.auth_key(),
            federated: false,
            room: sams.id(),
            roster,
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::PrivateChannel { room: sams.id() }
    );
    assert!(matches!(
        open_with(&mut sam, &sams, None).await,
        RoomEvent::Opened { .. }
    ));
    list_as(&mut sam, &sam_secret, &sams, "General", None).await;
    assert!(matches!(
        answer(&mut sam).await,
        RoomEvent::ChannelListed {
            listing: Some(_),
            ..
        }
    ));
    assert_eq!(public_list(&mut kim).await, [listed("General", None, true)]);

    // Where nobody makes public channels, nobody lists one.
    let server = start_with(Config {
        domain: "example.org".into(),
        channels: hermod_proto::ChannelRules {
            public: hermod_proto::ChannelMakers::Nobody,
            ..Default::default()
        },
        ..Config::default()
    })
    .await;
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    let secret = kims_channel(&mut kim, &key).await;
    list_as(&mut kim, &secret, &key, "General", None).await;
    turned_down(
        &mut kim,
        &key.id(),
        "list_channel",
        "Nobody can put a channel on this server's public list.",
    )
    .await;
}

#[tokio::test]
async fn people_ask_to_join_a_listed_channel_and_its_admins_answer() {
    use hermod_proto::AskResult;
    use hermod_proto::moderation::Policy;
    let server = start().await;
    for name in ["Bo", "Eve"] {
        server.db.create_user(name, PASSWORD).await.unwrap();
    }
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut bo = connect(&server.url, "Bo").await;
    let mut eve = connect(&server.url, "Eve").await;
    let key = RoomKey::random();
    let room = key.id();
    let secret = kims_channel(&mut kim, &key).await;
    let_in_as(&mut kim, &key, &secret).await;
    sam.open(&key).await;
    make_public(&mut ana, "Lobby").await;

    // Nobody asks to join what is not on the list: an invite-only
    // channel nobody listed has no name to ask by, and a public channel
    // needs no asking.
    assert_eq!(ask_to_join(&mut ana, "General").await, AskResult::NotListed);
    assert_eq!(ask_to_join(&mut ana, "Lobby").await, AskResult::NotListed);
    list_as(&mut kim, &secret, &key, "General", None).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed { .. }
    ));
    assert!(matches!(
        answer(&mut sam).await,
        RoomEvent::ChannelListed { .. }
    ));

    // Ana asks. The channel's owner is told who waits; a member who is
    // not on its staff is told nothing.
    assert_eq!(ask_to_join(&mut ana, "general").await, AskResult::Sent);
    assert_eq!(requests_told(&mut kim, &room).await, ["Ana@example.org"]);
    quiet(&mut sam.ws).await;
    // Asking twice leaves one request, and tells the admins once.
    assert_eq!(ask_to_join(&mut ana, "General").await, AskResult::Waiting);
    // Those who are in the channel already have nothing to ask.
    assert_eq!(ask_to_join(&mut sam, "General").await, AskResult::Member);
    assert_eq!(ask_to_join(&mut kim, "General").await, AskResult::Member);
    assert_eq!(ask_to_join(&mut bo, "General").await, AskResult::Sent);
    assert_eq!(
        requests_told(&mut kim, &room).await,
        ["Ana@example.org", "Bo@example.org"]
    );
    // A request has a token that its answer must carry back, so that
    // an invitation is taken as the answer only by the device that
    // asked. Bo's device asks again with one: the request is the same
    // one, and the admins are told the token. Asked again with the
    // same token, they are told nothing; a token from another device
    // of his replaces it, and they are told that one.
    let tokens_told = |event: RoomEvent| match event {
        RoomEvent::JoinRequests { waiting, .. } => waiting
            .into_iter()
            .map(|w| (w.from, w.token))
            .collect::<Vec<_>>(),
        other => panic!("expected the requests to join, got {other:?}"),
    };
    let (first, second) = (
        hermod_proto::RequestToken::random(),
        hermod_proto::RequestToken::random(),
    );
    let waiting_with = |token: &hermod_proto::RequestToken| {
        [
            ("Ana@example.org".to_string(), same_token()),
            ("Bo@example.org".to_string(), token.clone()),
        ]
    };
    let again = AskResult::Waiting;
    assert_eq!(ask_with(&mut bo, "General", &first).await, again);
    assert_eq!(tokens_told(answer(&mut kim).await), waiting_with(&first));
    assert_eq!(ask_with(&mut bo, "General", &first).await, again);
    quiet(&mut kim.ws).await;
    assert_eq!(ask_with(&mut bo, "General", &second).await, again);
    assert_eq!(tokens_told(answer(&mut kim).await), waiting_with(&second));
    assert_eq!(
        server
            .db
            .request_token(&room, "bo@example.org")
            .await
            .unwrap(),
        Some(second)
    );

    // An admin who opens the channel later is told who waits; a member
    // is not.
    let mut kim_phone = connect(&server.url, "Kim").await;
    assert!(matches!(
        open_with(&mut kim_phone, &key, None).await,
        RoomEvent::Opened { .. }
    ));
    assert!(matches!(
        answer(&mut kim_phone).await,
        RoomEvent::ChannelListed { .. }
    ));
    assert_eq!(
        requests_told(&mut kim_phone, &room).await,
        ["Ana@example.org", "Bo@example.org"]
    );
    drop(kim_phone);
    let mut sam_phone = connect(&server.url, "Sam").await;
    assert!(matches!(
        open_with(&mut sam_phone, &key, None).await,
        RoomEvent::Opened { .. }
    ));
    assert!(matches!(
        answer(&mut sam_phone).await,
        RoomEvent::ChannelListed { .. }
    ));
    quiet(&mut sam_phone.ws).await;
    drop(sam_phone);

    // Only the channel's admins answer a request: a member's signature
    // is nobody's on the staff, and the owner's for another asker does
    // not answer this one.
    let answer_as = |person: &Person, signer: &AccountSecret, who: &str, signed_for: &str| {
        RoomRequest::AnswerJoinRequest {
            room: room.clone(),
            who: who.into(),
            signature: signer.sign_admin_action(
                &person.challenge,
                &room,
                &hermod_proto::join_request_action(signed_for),
            ),
        }
    };
    let request = answer_as(
        &sam,
        &AccountSecret::generate(),
        "Ana@example.org",
        "Ana@example.org",
    );
    send_room(&mut sam.ws, request).await;
    loop {
        match recv_room(&mut sam.ws).await {
            RoomEvent::Joined { .. } | RoomEvent::Left { .. } => {}
            RoomEvent::Error { message, .. } => {
                assert!(
                    message.contains("Only the channel's Admins and Owners"),
                    "{message}"
                );
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    let request = answer_as(&kim, &secret, "Ana@example.org", "Bo@example.org");
    send_room(&mut kim.ws, request).await;
    turned_down(
        &mut kim,
        &room,
        "answer_join_request",
        "Only the channel's Admins and Owners",
    )
    .await;
    // Kim answers Ana's, however the address is written. The server is
    // not told how: it only stops showing the request.
    let request = answer_as(&kim, &secret, "ana@EXAMPLE.org", "ana@EXAMPLE.org");
    send_room(&mut kim.ws, request).await;
    assert_eq!(requests_told(&mut kim, &room).await, ["Bo@example.org"]);
    // A request that is answered is not made again the same day.
    assert_eq!(ask_to_join(&mut ana, "General").await, AskResult::TooMany);
    // Answering what nobody asked changes nothing.
    let request = answer_as(&kim, &secret, "Eve@example.org", "Eve@example.org");
    send_room(&mut kim.ws, request).await;
    assert_eq!(requests_told(&mut kim, &room).await, ["Bo@example.org"]);

    // Someone the channel banned is answered like anyone else, and the
    // admins are not troubled.
    let rules = |version, no_join_requests| Policy {
        room: room.clone(),
        version,
        private: true,
        banned: vec!["eve@example.org".into()],
        no_join_requests,
        local_to: Some("example.org".into()),
        ..Policy::default()
    };
    let set_rules = |policy: Policy| RoomRequest::SetPolicy {
        room: room.clone(),
        policy: secret.sign_policy(&Policy {
            roster: 1,
            ..policy
        }),
    };
    send_room(&mut kim.ws, set_rules(rules(1, false))).await;
    loop {
        if let RoomEvent::ChannelChanged { .. } = recv_room(&mut kim.ws).await {
            break;
        }
    }
    assert_eq!(ask_to_join(&mut eve, "General").await, AskResult::Sent);
    quiet(&mut kim.ws).await;

    // The admins turn requests off: the list says so, and asking is
    // answered that the channel takes none.
    assert_eq!(
        public_list(&mut eve).await,
        [listed("General", None, true), public("Lobby")]
    );
    send_room(&mut kim.ws, set_rules(rules(2, true))).await;
    loop {
        if let RoomEvent::ChannelChanged { .. } = recv_room(&mut kim.ws).await {
            break;
        }
    }
    assert_eq!(
        public_list(&mut eve).await,
        [listed("General", None, false), public("Lobby")]
    );
    assert_eq!(ask_to_join(&mut eve, "General").await, AskResult::Closed);
    send_room(&mut kim.ws, set_rules(rules(3, false))).await;
    loop {
        if let RoomEvent::ChannelChanged { .. } = recv_room(&mut kim.ws).await {
            break;
        }
    }

    // Taking the channel off the list drops what waited, and tells the
    // admins nobody waits.
    send_room(
        &mut kim.ws,
        RoomRequest::UnlistChannel {
            room: room.clone(),
            signature: secret.sign_admin_action(
                &kim.challenge,
                &room,
                hermod_proto::UNLIST_CHANNEL_ACTION,
            ),
        },
    )
    .await;
    assert_eq!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed {
            room: room.clone(),
            listing: None,
        }
    );
    assert_eq!(requests_told(&mut kim, &room).await, [] as [&str; 0]);
    assert_eq!(ask_to_join(&mut bo, "General").await, AskResult::NotListed);
    // Listed again, it starts with nobody waiting.
    list_as(&mut kim, &secret, &key, "General", None).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed { .. }
    ));
    assert_eq!(ask_to_join(&mut bo, "General").await, AskResult::Sent);
    assert_eq!(requests_told(&mut kim, &room).await, ["Bo@example.org"]);
}

#[tokio::test]
async fn asking_to_join_is_rate_limited() {
    use hermod_proto::AskResult;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let key = RoomKey::random();
    let secret = kims_channel(&mut kim, &key).await;
    list_as(&mut kim, &secret, &key, "General", None).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed { .. }
    ));
    // One account asks one channel only so often, however the name is
    // written, whatever the answer.
    assert_eq!(ask_to_join(&mut ana, "General").await, AskResult::Sent);
    let mut asked = 1;
    loop {
        let name = if asked % 2 == 0 { "General" } else { "GENERAL" };
        match ask_to_join(&mut ana, name).await {
            AskResult::Waiting => asked += 1,
            AskResult::TooMany => break,
            other => panic!("unexpected {other:?}"),
        }
        assert!(asked <= 20, "never limited");
    }
    assert_eq!(asked, 20);
    // The limit is the account's for that channel: asking for others is
    // still answered, up to the account's limit on notes in all.
    assert_eq!(
        ask_to_join(&mut ana, "Elsewhere").await,
        AskResult::NotListed
    );
    let mut more = 0;
    while ask_to_join(&mut ana, &format!("Name{more}")).await == AskResult::NotListed {
        more += 1;
        assert!(more <= 100, "never limited");
    }
    assert!(more > 20, "{more}");
    // The admins heard of one request.
    assert_eq!(
        requests_told(&mut kim, &key.id()).await,
        ["Ana@example.org"]
    );
    quiet(&mut kim.ws).await;
}

#[tokio::test]
async fn a_listing_follows_its_channel_to_a_new_key_and_ends_when_it_goes_public() {
    use hermod_proto::AskResult;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let key = RoomKey::random();
    let room = key.id();
    let secret = kims_channel(&mut kim, &key).await;
    let admin = ChannelAdmin(secret.clone());
    list_as(&mut kim, &secret, &key, "General", Some("All of it")).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed { .. }
    ));
    assert_eq!(ask_to_join(&mut ana, "General").await, AskResult::Sent);
    assert_eq!(requests_told(&mut kim, &room).await, ["Ana@example.org"]);

    // The channel moves to a new key and stays invite only: it is still
    // on the list, and whoever waited still waits.
    start_group(&mut kim, &key).await;
    let new = RoomKey::random();
    let request = move_request(&kim.challenge, &admin, &room, &new, None, 1, 0, b"note");
    send_room(&mut kim.ws, request).await;
    moved(&mut kim).await;
    // The room it left only says that the channel moved, and only to
    // those who have it open. Sam does not: he is told what anyone is
    // told of a room they have not opened, and cannot tell from it
    // that a channel was ever there.
    let to_the_old_room = || RoomRequest::Message {
        room: room.clone(),
        item: hermod_proto::HistoryItem {
            epoch: 0,
            data: b"anyone here".to_vec(),
        },
        data: b"anyone here".to_vec(),
        owner: None,
    };
    let told = |event: RoomEvent| match event {
        RoomEvent::Error { message, .. } => message,
        other => panic!("{other:?}"),
    };
    send_room(&mut kim.ws, to_the_old_room()).await;
    assert_eq!(
        told(answer(&mut kim).await),
        "The channel moved. Open it again."
    );
    send_room(&mut sam.ws, to_the_old_room()).await;
    assert_eq!(told(answer(&mut sam).await), "Open the conversation first.");
    assert_eq!(
        public_list(&mut sam).await,
        [listed("General", Some("All of it"), true)]
    );
    assert_eq!(server.db.listing(&room).await.unwrap(), None);
    assert_eq!(ask_to_join(&mut ana, "General").await, AskResult::Waiting);
    assert!(matches!(
        open_with(&mut kim, &new, None).await,
        RoomEvent::Opened { .. }
    ));
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed {
            listing: Some(_),
            ..
        }
    ));
    assert_eq!(
        requests_told(&mut kim, &new.id()).await,
        ["Ana@example.org"]
    );
    start_group(&mut kim, &new).await;

    // It becomes a public channel, by the name it was listed under: the
    // listing ends, nobody waits to be let in, and the name is the
    // public channel's.
    let public_key = RoomKey::for_channel("General", "example.org", hermod_proto::Reach::Local);
    let request = move_request(
        &kim.challenge,
        &admin,
        &new.id(),
        &public_key,
        Some("General"),
        2,
        0,
        b"note",
    );
    send_room(&mut kim.ws, request).await;
    moved(&mut kim).await;
    assert_eq!(public_list(&mut sam).await, [public("General")]);
    assert_eq!(server.db.listing(&new.id()).await.unwrap(), None);
    assert_eq!(
        server
            .db
            .join_requests(&new.id(), i64::MAX / 2)
            .await
            .unwrap(),
        []
    );
    assert_eq!(ask_to_join(&mut ana, "General").await, AskResult::NotListed);
}

/// A public name, or a name for the public list, that looks like one
/// the server has is refused, and the refusal says which: another
/// script's letters, a capital I or a digit one for a small l.
#[tokio::test]
async fn a_name_that_looks_like_a_public_one_is_refused() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    make_public(&mut ana, "Help").await;
    let says = "That name looks too much like Help, which already exists.";
    // Cyrillic En, Ie and Er; one Cyrillic letter among Latin ones; a
    // capital I; and a digit one, with the sign of a local channel.
    for name in ["\u{41d}\u{435}l\u{440}", "H\u{435}lp", "HeIp", "&He1p"] {
        send_room(
            &mut kim.ws,
            RoomRequest::ChannelCreate {
                federated: false,
                name: name.into(),
                roster: None,
                rules: None,
            },
        )
        .await;
        error_saying(&mut kim.ws, says).await;
    }
    // An invite-only channel is not put on the list by such a name.
    let key = RoomKey::random();
    let secret = kims_channel(&mut kim, &key).await;
    list_as(&mut kim, &secret, &key, "He\u{4cf}p", None).await;
    turned_down(&mut kim, &key.id(), "list_channel", says).await;
    assert_eq!(public_list(&mut ana).await, [public("Help")]);
    // Another name is fine, and then counts the same way.
    list_as(&mut kim, &secret, &key, "Garden", None).await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::ChannelListed { .. }
    ));
    send_room(
        &mut ana.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "G\u{430}rden".into(),
            roster: None,
            rules: None,
        },
    )
    .await;
    error_saying(
        &mut ana.ws,
        "That name looks too much like Garden, which already exists.",
    )
    .await;
}

/// What the server says of the account being local to it, next.
async fn told_local(ws: &mut Ws) -> (bool, bool) {
    wait_for(ws, |m| match m {
        ServerMessage::LocalAccount { on, locked } => Some((on, locked)),
        _ => None,
    })
    .await
}

#[tokio::test]
async fn new_accounts_start_local_where_the_operator_says_so() {
    use hermod_server::config::{FederationSection, NewAccounts};
    // As shipped, a new account can reach other servers.
    let server = start().await;
    set_signups(&server, SignupMode::Open).await;
    let (_lee, reply) = first_reply(&server.url, signup("Lee", PASSWORD, None)).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");
    let account = server.db.find_user("Lee").await.unwrap().unwrap();
    assert!(!account.local && !account.local_locked);

    // Where the operator starts accounts local, they are, each login is
    // told so, and the person can change it: the admins did not set it.
    let server = start_with(Config {
        domain: "example.org".into(),
        // What the command line changes is seen soon.
        session_check: Duration::from_millis(100),
        federation: FederationSection {
            new_accounts: NewAccounts::Local,
            ..FederationSection::default()
        },
        ..Config::default()
    })
    .await;
    set_signups(&server, SignupMode::Open).await;
    let (mut lee, reply) = first_reply(&server.url, signup("Lee", PASSWORD, None)).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");
    assert_eq!(told_local(&mut lee).await, (true, false));
    let account = server.db.find_user("Lee").await.unwrap().unwrap();
    assert!(account.local && !account.local_locked);
    // The accounts that were there before are as they were.
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();
    assert!(!kim.local);

    // Turned off by the person, on every device of theirs, and on again.
    let (mut phone, reply) = login_as(&server.url, "Lee", "lee-phone").await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");
    assert_eq!(told_local(&mut phone).await, (true, false));
    send(&mut lee, ClientMessage::SetLocalAccount { on: false }).await;
    assert_eq!(told_local(&mut lee).await, (false, false));
    assert_eq!(told_local(&mut phone).await, (false, false));
    assert_eq!(
        server.db.local_account(account.id).await.unwrap(),
        (false, false)
    );
    // Asked for what it is already, the device is still answered.
    send(&mut lee, ClientMessage::SetLocalAccount { on: false }).await;
    assert_eq!(told_local(&mut lee).await, (false, false));
    send(&mut phone, ClientMessage::SetLocalAccount { on: true }).await;
    assert_eq!(told_local(&mut phone).await, (true, false));
    assert_eq!(told_local(&mut lee).await, (true, false));

    // Set by an admin, the person cannot change it, and is told why.
    assert!(
        server
            .db
            .set_local_account(account.id, true, true)
            .await
            .unwrap()
    );
    assert_eq!(told_local(&mut lee).await, (true, true));
    send(&mut lee, ClientMessage::SetLocalAccount { on: false }).await;
    let refused = loop {
        match recv(&mut lee).await {
            ServerMessage::Error { message } => break message,
            _ => continue,
        }
    };
    assert_eq!(
        refused,
        "The Admins of example.org made this account local to the server. Only they can change that."
    );
    assert_eq!(
        server.db.local_account(account.id).await.unwrap(),
        (true, true)
    );
}

/// The next answer about the account's contact tickets.
async fn contact_tickets(ws: &mut Ws) -> hermod_proto::ContactTicketAnswer {
    loop {
        match recv(ws).await {
            ServerMessage::ContactTickets { answer } => return answer,
            ServerMessage::Error { message } => panic!("refused: {message}"),
            _ => {}
        }
    }
}

#[tokio::test]
async fn an_account_makes_lists_checks_and_revokes_its_contact_tickets() {
    use hermod_proto::{ContactTicketAnswer, ContactTicketRequest, JoinTicket, TicketRefusal};
    let server = start().await;
    let mut kim = login(&server.url, "Kim").await;
    let mut sam = login(&server.url, "Sam").await;
    let ask = |request| ClientMessage::ContactTickets { request };
    let create = |ticket: &JoinTicket, label: Option<&str>, uses| {
        ask(ContactTicketRequest::Create {
            hash: ticket.hash().to_vec(),
            label: label.map(str::to_string),
            expires_in: Some(3600),
            uses,
        })
    };
    let check = |ticket: &JoinTicket, from: &str| {
        ask(ContactTicketRequest::Use {
            ticket: ticket.clone(),
            from: from.into(),
        })
    };

    // Kim makes one for one person, with a label.
    let ticket = JoinTicket::random();
    send(&mut kim, create(&ticket, Some(" Choir "), Some(1))).await;
    let ContactTicketAnswer::Created { id, hash } = contact_tickets(&mut kim).await else {
        panic!("not created");
    };
    assert_eq!(hash, ticket.hash().to_vec());
    send(&mut kim, ask(ContactTicketRequest::List)).await;
    let ContactTicketAnswer::List { tickets } = contact_tickets(&mut kim).await else {
        panic!("not listed");
    };
    assert_eq!(tickets.len(), 1);
    assert_eq!(tickets[0].id, id);
    assert_eq!(tickets[0].by, "kim@example.org");
    assert_eq!(tickets[0].label.as_deref(), Some("Choir"));
    assert_eq!((tickets[0].uses_left, tickets[0].used), (Some(1), 0));
    assert!(tickets[0].expires_at.is_some());
    // The table holds the hash, never the ticket.
    assert!(!format!("{tickets:?}").contains(&ticket.to_text()));

    // It is Kim's: Sam's server-side list has none, and for Sam it is
    // no ticket at all.
    send(&mut sam, ask(ContactTicketRequest::List)).await;
    assert_eq!(
        contact_tickets(&mut sam).await,
        ContactTicketAnswer::List { tickets: vec![] }
    );
    send(&mut sam, check(&ticket, "ana@example.net")).await;
    assert_eq!(
        contact_tickets(&mut sam).await,
        ContactTicketAnswer::Checked {
            from: "ana@example.net".into(),
            refused: Some(TicketRefusal::Unknown)
        }
    );

    // It lets one sender through, asked about twice, and nobody after.
    for _ in 0..2 {
        send(&mut kim, check(&ticket, "ana@example.net")).await;
        assert_eq!(
            contact_tickets(&mut kim).await,
            ContactTicketAnswer::Checked {
                from: "ana@example.net".into(),
                refused: None
            }
        );
    }
    send(&mut kim, check(&ticket, "bo@example.net")).await;
    assert_eq!(
        contact_tickets(&mut kim).await,
        ContactTicketAnswer::Checked {
            from: "bo@example.net".into(),
            refused: Some(TicketRefusal::UsedUp)
        }
    );
    // The sender is kept with the ticket, so it is an address and no
    // longer than one: megabytes sent in its place are refused and
    // nothing is kept.
    let unlimited = JoinTicket::random();
    send(&mut kim, create(&unlimited, None, None)).await;
    contact_tickets(&mut kim).await;
    for bad in ["x".repeat(100_000), "bo".into(), "@example.net".into()] {
        send(&mut kim, check(&unlimited, &bad)).await;
        admin_refused(&mut kim, "not the address of a sender").await;
    }
    send(&mut kim, ask(ContactTicketRequest::List)).await;
    let ContactTicketAnswer::List { tickets } = contact_tickets(&mut kim).await else {
        panic!("not listed");
    };
    // The first is used up and no longer listed; this one took no use.
    assert_eq!(tickets.len(), 1);
    assert_eq!(tickets[0].used, 0);
    send(
        &mut kim,
        ask(ContactTicketRequest::Revoke {
            id: Some(tickets[0].id),
        }),
    )
    .await;
    contact_tickets(&mut kim).await;
    // One nobody made.
    send(&mut kim, check(&JoinTicket::random(), "bo@example.net")).await;
    assert_eq!(
        contact_tickets(&mut kim).await,
        ContactTicketAnswer::Checked {
            from: "bo@example.net".into(),
            refused: Some(TicketRefusal::Unknown)
        }
    );

    // Revoking one, then all.
    let (second, third) = (JoinTicket::random(), JoinTicket::random());
    send(&mut kim, create(&second, None, None)).await;
    let ContactTicketAnswer::Created { id: second_id, .. } = contact_tickets(&mut kim).await else {
        panic!("not created");
    };
    send(&mut kim, create(&third, None, None)).await;
    contact_tickets(&mut kim).await;
    send(
        &mut kim,
        ask(ContactTicketRequest::Revoke {
            id: Some(second_id),
        }),
    )
    .await;
    assert_eq!(
        contact_tickets(&mut kim).await,
        ContactTicketAnswer::Revoked { count: 1 }
    );
    send(&mut kim, check(&second, "bo@example.net")).await;
    assert_eq!(
        contact_tickets(&mut kim).await,
        ContactTicketAnswer::Checked {
            from: "bo@example.net".into(),
            refused: Some(TicketRefusal::Unknown)
        }
    );
    send(&mut kim, ask(ContactTicketRequest::Revoke { id: None })).await;
    assert_eq!(
        contact_tickets(&mut kim).await,
        ContactTicketAnswer::Revoked { count: 1 }
    );
    send(&mut kim, ask(ContactTicketRequest::List)).await;
    assert_eq!(
        contact_tickets(&mut kim).await,
        ContactTicketAnswer::List { tickets: vec![] }
    );

    // Terms no ticket can have are refused, and the same hash twice.
    for request in [
        ContactTicketRequest::Create {
            hash: vec![1; 31],
            label: None,
            expires_in: None,
            uses: None,
        },
        ContactTicketRequest::Create {
            hash: third.hash().to_vec(),
            label: None,
            expires_in: Some(hermod_proto::MOST_TICKET_SECONDS + 1),
            uses: None,
        },
        ContactTicketRequest::Create {
            hash: third.hash().to_vec(),
            label: None,
            expires_in: None,
            uses: Some(0),
        },
    ] {
        send(&mut kim, ask(request)).await;
        let reply = recv(&mut kim).await;
        assert_eq!(
            reply,
            ServerMessage::Error {
                message: "That contact link cannot be made.".into()
            }
        );
    }
}

/// The next room event that `pick` takes, waited for up to ten seconds:
/// for what the server does by its clock.
async fn wait_room_long(ws: &mut Ws, pick: impl Fn(&RoomEvent) -> bool) -> RoomEvent {
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match ws.room.pop_front() {
            Some(event) if pick(&event) => return event,
            Some(_) => {}
            None => {
                assert!(
                    tokio::time::Instant::now() < until,
                    "timed out waiting for a room event"
                );
                ws.pull(WAIT).await;
            }
        }
    }
}

/// A move to a new key is an admin's or an owner's. The server takes
/// one from an admin. It does not take one from her that makes the
/// channel public, nor a move from a moderator.
#[tokio::test]
async fn an_admin_moves_a_channel_to_a_new_key() {
    use hermod_proto::moderation::Level;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let mut bo = connect(&server.url, "Bo").await;
    let (kim_key, ana_key, bo_key) = (
        ChannelAdmin::named(&server.db, "Kim").await,
        ChannelAdmin::generate(),
        ChannelAdmin::generate(),
    );
    let key = RoomKey::random();
    let room = key.id();
    let roster = hermod_proto::moderation::NextRoster::first(&room).roster(vec![
        staff(&kim_key, "kim", Level::Owner),
        staff(&ana_key, "ana", Level::Admin),
        staff(&bo_key, "bo", Level::Moderator),
    ]);
    send_room(
        &mut kim.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: room.clone(),
            roster: kim_key.0.sign_roster(&roster),
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::PrivateChannel { room: room.clone() }
    );
    let opened = |event: RoomEvent| matches!(event, RoomEvent::Opened { .. });
    assert!(opened(open_with(&mut kim, &key, None).await));
    start_group(&mut kim, &key).await;
    // Ana, an admin, and Bo, a moderator, are on the staff and need no
    // ticket.
    assert!(opened(open_with(&mut ana, &key, None).await));
    assert!(opened(open_with(&mut bo, &key, None).await));

    // A moderator's move is refused, and so is an admin's that would
    // make the channel public: that is an owner's.
    let new = RoomKey::random();
    send_room(
        &mut bo.ws,
        move_request(&bo.challenge, &bo_key, &room, &new, None, 1, 0, b"x"),
    )
    .await;
    move_refused(&mut bo.ws, "not signed by one of").await;
    let named = RoomKey::for_channel("Den", "example.org", hermod_proto::Reach::Local);
    send_room(
        &mut ana.ws,
        move_request(
            &ana.challenge,
            &ana_key,
            &room,
            &named,
            Some("Den"),
            1,
            0,
            b"x",
        ),
    )
    .await;
    move_refused(&mut ana.ws, "Only a channel Owner can do that.").await;

    // Her move to a new key is taken.
    send_room(
        &mut ana.ws,
        move_request(&ana.challenge, &ana_key, &room, &new, None, 1, 0, b"note"),
    )
    .await;
    let moved = wait_room(&mut ana.ws, |e| matches!(e, RoomEvent::Moved { .. })).await;
    assert_eq!(
        moved,
        RoomEvent::Moved {
            room: room.clone(),
            new_room: new.id(),
            version: 1,
            signature: ana_key.sign_move(&room, &new.id(), 1),
            epoch: 0,
            data: b"note".to_vec(),
        }
    );
    assert!(server.db.channel_by_room(&room).await.unwrap().is_none());
    assert!(
        server
            .db
            .channel_by_room(&new.id())
            .await
            .unwrap()
            .is_some()
    );
}

/// A public channel's room follows from its name, so a move of one to
/// another public room gives it another name, and frees the one it
/// had for whoever makes a channel next. That is an owner's alone: an
/// admin's move is for a new key, which only an invite-only channel
/// has.
#[tokio::test]
async fn only_an_owner_gives_a_public_channel_another_name() {
    use hermod_proto::moderation::Level;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let (kim_key, ana_key) = (
        ChannelAdmin::named(&server.db, "Kim").await,
        ChannelAdmin::generate(),
    );
    let lobby = RoomKey::for_channel("Lobby", "example.org", hermod_proto::Reach::Local);
    let room = lobby.id();
    let roster = hermod_proto::moderation::NextRoster::first(&room).roster(vec![
        staff(&kim_key, "kim", Level::Owner),
        staff(&ana_key, "ana", Level::Admin),
    ]);
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Lobby".into(),
            roster: Some(kim_key.0.sign_roster(&roster)),
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Channel { created: true, .. }
    ));
    kim.open(&lobby).await;
    start_group(&mut kim, &lobby).await;
    ana.open(&lobby).await;

    let foyer = RoomKey::for_channel("Foyer", "example.org", hermod_proto::Reach::Local);
    let rename = |challenge: &[u8], by: &ChannelAdmin| {
        move_request(challenge, by, &room, &foyer, Some("Foyer"), 1, 0, b"x")
    };
    send_room(&mut ana.ws, rename(&ana.challenge, &ana_key)).await;
    move_refused(&mut ana.ws, "Only a channel Owner can do that.").await;
    assert_eq!(server.db.list_channels().await.unwrap(), ["Lobby"]);

    send_room(&mut kim.ws, rename(&kim.challenge, &kim_key)).await;
    wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::Moved { .. })).await;
    assert_eq!(server.db.list_channels().await.unwrap(), ["Foyer"]);
}

/// A move brings a whole new set of rules. They are held to what rules
/// set in place are held to: nobody keeps out one of the staff of
/// their own rank or above, and whoever the new rules keep out is no
/// member of the new room.
#[tokio::test]
async fn the_rules_of_a_move_ban_nobody_of_the_movers_rank() {
    use hermod_proto::moderation::{Level, Policy};
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut sam = connect(&server.url, "Sam").await;
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let (kim_key, ana_key, bo_key) = (
        ChannelAdmin::named(&server.db, "Kim").await,
        ChannelAdmin::generate(),
        ChannelAdmin::generate(),
    );
    let key = RoomKey::random();
    let room = key.id();
    let roster = hermod_proto::moderation::NextRoster::first(&room).roster(vec![
        staff(&kim_key, "kim", Level::Owner),
        staff(&ana_key, "ana", Level::Admin),
        staff(&bo_key, "bo", Level::Admin),
    ]);
    send_room(
        &mut kim.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: room.clone(),
            roster: kim_key.0.sign_roster(&roster),
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::PrivateChannel { room: room.clone() }
    );
    let opened = |event: RoomEvent| matches!(event, RoomEvent::Opened { .. });
    assert!(opened(open_with(&mut kim, &key, None).await));
    start_group(&mut kim, &key).await;
    assert!(opened(open_with(&mut ana, &key, None).await));
    // Sam is a member, and not on the staff.
    let sam_id = server.db.find_user("Sam").await.unwrap().unwrap().id;
    server.db.note_member(&room, sam_id).await.unwrap();

    let moving = |challenge: &[u8], to: &RoomKey, banned: &str| {
        let mut request = move_request(challenge, &ana_key, &room, to, None, 1, 0, b"x");
        if let RoomRequest::MoveChannel { policy, .. } = &mut request {
            *policy = ana_key.sign_policy(&Policy {
                room: to.id(),
                version: 1,
                private: true,
                banned: vec![banned.into()],
                ..Policy::default()
            });
        }
        request
    };
    // Ana and Bo are both admins: her move does not keep him out. Nor
    // does it keep out their whole server, and with it the owner.
    let new = RoomKey::random();
    for (banned, says) in [
        ("bo@example.org", "the same or a higher role"),
        ("@example.org", "a higher role than the signer"),
    ] {
        send_room(&mut ana.ws, moving(&ana.challenge, &new, banned)).await;
        move_refused(&mut ana.ws, says).await;
    }
    assert!(server.db.channel_by_room(&room).await.unwrap().is_some());

    // Sam is below her. The move is taken, and he is no member of the
    // new room.
    send_room(&mut ana.ws, moving(&ana.challenge, &new, "sam@example.org")).await;
    wait_room(&mut ana.ws, |e| matches!(e, RoomEvent::Moved { .. })).await;
    assert!(!server.db.is_member(&new.id(), sam_id).await.unwrap());
    let ana_id = server.db.find_user("Ana").await.unwrap().unwrap().id;
    assert!(server.db.is_member(&new.id(), ana_id).await.unwrap());
    quiet(&mut sam.ws).await;
}

/// A device's push watch names no account, so it is not found when
/// the account is put out of a channel while the device is away. The
/// device names it when it comes back to open the room: turned away,
/// it is not woken about the room any more.
#[tokio::test]
async fn a_device_that_is_turned_away_is_woken_no_more() {
    use hermod_proto::moderation::Level;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let watch_request = |room: &str, watch: &str| {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use web_push_native::p256;
        use web_push_native::p256::elliptic_curve::sec1::ToSec1Point;
        let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
        RoomRequest::Watch {
            room: room.into(),
            watch: watch.into(),
            endpoint: format!("https://push.example.org/up/{watch}"),
            p256dh: URL_SAFE_NO_PAD.encode(secret.public_key().to_sec1_point(false).as_bytes()),
            auth: URL_SAFE_NO_PAD.encode([9u8; 16]),
        }
    };
    let watches = |room: &str, most: usize| {
        let (db, room) = (server.db.clone(), room.to_string());
        async move {
            for _ in 0..250 {
                if db.watches(&room).await.unwrap().len() == most {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            false
        }
    };

    // Server staff restrict Ana from public channels while she is offline.
    let hiking = plain_channel(&mut kim, "Hiking").await;
    start_group(&mut kim, &hiking).await;
    ana.open(&hiking).await;
    send_room(&mut ana.ws, watch_request(&hiking.id(), "ana-watch")).await;
    assert!(watches(&hiking.id(), 1).await, "the watch was not kept");
    drop(ana);
    assert!(server.db.set_restricted("Ana", true).await.unwrap());
    assert_eq!(server.db.watches(&hiking.id()).await.unwrap().len(), 1);
    let mut ana = connect(&server.url, "Ana").await;
    let open = ana.open_request(&hiking, Some("ana-watch"));
    send_room(&mut ana.ws, open).await;
    wait_room(
        &mut ana.ws,
        |e| matches!(e,RoomEvent::Restricted{room,..} if room==&hiking.id()),
    )
    .await;
    assert!(server.db.set_restricted("Ana", false).await.unwrap());
    assert!(server.db.watches(&hiking.id()).await.unwrap().is_empty());

    // Ana is put out of an invite-only channel: without a ticket she
    // is not let in again.
    let mut sam = connect(&server.url, "Sam").await;
    let owner = ChannelAdmin::named(&server.db, "Kim").await;
    let key = RoomKey::random();
    let room = key.id();
    let roster = hermod_proto::moderation::NextRoster::first(&room).roster(vec![staff(
        &owner,
        "kim",
        Level::Owner,
    )]);
    send_room(
        &mut sam.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: room.clone(),
            roster: owner.0.sign_roster(&roster),
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::PrivateChannel { room: room.clone() }
    );
    assert!(matches!(
        open_with(&mut sam, &key, None).await,
        RoomEvent::Opened { .. }
    ));
    start_group(&mut sam, &key).await;
    let ana_id = server.db.find_user("Ana").await.unwrap().unwrap().id;
    server.db.note_member(&room, ana_id).await.unwrap();
    assert!(matches!(
        open_with(&mut ana, &key, None).await,
        RoomEvent::Opened { .. }
    ));
    send_room(&mut ana.ws, watch_request(&room, "ana-watch")).await;
    assert!(watches(&room, 1).await, "the watch was not kept");
    drop(ana);
    assert!(server.db.forget_member(&room, ana_id).await.unwrap());
    let mut ana = connect(&server.url, "Ana").await;
    let open = ana.open_request(&key, Some("ana-watch"));
    send_room(&mut ana.ws, open).await;
    assert!(matches!(
        wait_room(&mut ana.ws, |e| matches!(
            e,
            RoomEvent::TicketRefused { .. }
        ))
        .await,
        RoomEvent::TicketRefused { .. }
    ));
    assert!(server.db.watches(&room).await.unwrap().is_empty());
}

/// Waits for a move to be refused with words that hold `says`,
/// whatever else the room is told meanwhile.
async fn move_refused(ws: &mut Ws, says: &str) {
    let refusal = wait_room(
        ws,
        |e| matches!(e, RoomEvent::Error { request: Some(r), .. } if r == "move_channel"),
    )
    .await;
    assert!(
        matches!(&refusal, RoomEvent::Error { message, .. } if message.contains(says)),
        "{refusal:?}"
    );
}

/// A guest pass makes whoever joins with it a member for a time. The
/// room is told who is a guest until when; at the end the server puts
/// the guest out, forgets the membership, and tells the room and the
/// channel's admins, who move the channel to a new key. An admin can
/// make a guest a member whose time does not end.
#[tokio::test]
async fn a_guest_is_put_out_when_the_pass_ends() {
    use hermod_proto::{GuestInfo, JoinTicket, TicketRefusal};
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let sam_keys = with_identity(&mut sam).await;
    let ana_keys = with_identity(&mut ana).await;
    let admin = ChannelAdmin::named(&server.db, "Kim").await;
    let key = RoomKey::random();
    let room = key.id();
    // Kim is the channel's owner, under her own address.
    let roster = hermod_proto::moderation::NextRoster::first(&room).roster(vec![
        hermod_proto::moderation::Admin {
            address: "kim@example.org".into(),
            ..admin.admin()
        },
    ]);
    send_room(
        &mut kim.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: room.clone(),
            roster: admin.0.sign_roster(&roster),
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::PrivateChannel { room: room.clone() }
    );
    let opened = |event: RoomEvent| matches!(event, RoomEvent::Opened { .. });
    assert!(opened(open_with(&mut kim, &key, None).await));
    let pass_for = |ticket: &JoinTicket, guest| RoomRequest::CreateTicket {
        room: room.clone(),
        hash: ticket.hash().to_vec(),
        key: ticket.key(),
        label: None,
        expires_in: None,
        uses: Some(3),
        guest,
        listener: false,
        made: 0,
        signature: Vec::new(),
    };

    // A pass lasts 30 days at most, and not no time at all.
    let pass = JoinTicket::random();
    for bad in [0, hermod_proto::MOST_GUEST_SECONDS + 1] {
        send_room(
            &mut kim.ws,
            staff_signed(&admin, "kim@example.org", pass_for(&pass, Some(bad))),
        )
        .await;
        refused(&mut kim.ws, &room, "create_ticket", "at most 30 days").await;
    }
    // Kim is on the channel's staff, so her ticket counts only with her
    // signature over all of it. A server between her device and this
    // one that took the guest pass off the ticket, or the signature
    // with it, would have made a ticket that lets in a member for
    // good.
    let not_signed = "not the one a member of the channel's staff signed";
    send_room_as_is(&mut kim.ws, pass_for(&pass, Some(4))).await;
    refused(&mut kim.ws, &room, "create_ticket", "cannot be made").await;
    // Signed with a key that is not hers on the staff list, it is not
    // hers.
    send_room(&mut kim.ws, pass_for(&pass, Some(4))).await;
    refused(&mut kim.ws, &room, "create_ticket", not_signed).await;
    let RoomRequest::CreateTicket {
        made, signature, ..
    } = staff_signed(&admin, "kim@example.org", pass_for(&pass, Some(4)))
    else {
        unreachable!();
    };
    send_room(
        &mut kim.ws,
        RoomRequest::CreateTicket {
            room: room.clone(),
            hash: pass.hash().to_vec(),
            key: pass.key(),
            label: None,
            expires_in: None,
            uses: Some(3),
            guest: None,
            listener: false,
            made,
            signature,
        },
    )
    .await;
    refused(&mut kim.ws, &room, "create_ticket", not_signed).await;
    assert!(server.db.tickets(&room, None).await.unwrap().is_empty());
    send_room(
        &mut kim.ws,
        staff_signed(&admin, "kim@example.org", pass_for(&pass, Some(4))),
    )
    .await;
    assert!(matches!(
        answer(&mut kim).await,
        RoomEvent::TicketCreated { .. }
    ));
    // The list says it is a guest pass, and for how long.
    send_room(
        &mut kim.ws,
        RoomRequest::ListTickets {
            room: room.clone(),
            signature: None,
        },
    )
    .await;
    let RoomEvent::Tickets { tickets, .. } = answer(&mut kim).await else {
        panic!("no list");
    };
    assert_eq!(tickets[0].guest, Some(4));

    // Sam and Ana join with it: both are guests, and everyone in the
    // room is told until when.
    //
    // A guest's device signs for the pass, and the server lets a guest
    // in only with that: not without it, not signed for another length
    // or another account, not signed by another key, and not signed
    // long ago. None of those counts a use.
    let terms = RoomEvent::TicketRefused {
        room: room.clone(),
        why: TicketRefusal::Terms,
    };
    let sam_is = (&sam_keys, "sam@example.org");
    assert_eq!(open_with(&mut sam, &key, Some(&pass)).await, terms);
    assert_eq!(open_as_guest(&mut sam, &key, &pass, sam_is, 5).await, terms);
    assert_eq!(
        open_as_guest(&mut sam, &key, &pass, (&sam_keys, "ana@example.org"), 4).await,
        terms
    );
    assert_eq!(
        open_as_guest(&mut sam, &key, &pass, (&ana_keys, "sam@example.org"), 4).await,
        terms
    );
    let old = sam_keys.sign_join_accept(
        &room,
        "sam@example.org",
        &pass,
        4,
        false,
        u64::try_from(hermod_server::history::now()).unwrap() - 3600,
    );
    assert_eq!(open_signed(&mut sam, &key, Some(old)).await, terms);
    assert_eq!(
        server.db.tickets(&room, None).await.unwrap()[0].uses_left,
        Some(3)
    );
    let before = hermod_server::history::now();
    let sam_signed = guest_accept(&key, &pass, &sam_keys, "sam@example.org", 4);
    assert!(opened(
        open_signed(&mut sam, &key, Some(sam_signed.clone())).await
    ));
    assert!(opened(
        open_as_guest(&mut ana, &key, &pass, (&ana_keys, "ana@example.org"), 4).await
    ));
    let guests_of = |event: RoomEvent| match event {
        RoomEvent::Passes { guests, .. } => guests,
        other => panic!("expected passes, got {other:?}"),
    };
    let passes = |e: &RoomEvent| matches!(e, RoomEvent::Passes { guests, .. } if guests.len() == 2);
    for person in [&mut kim, &mut sam, &mut ana] {
        let guests = guests_of(wait_room(&mut person.ws, passes).await);
        let mut who: Vec<&str> = guests.iter().map(|g| g.address.as_str()).collect();
        who.sort_unstable();
        assert_eq!(who, ["ana@example.org", "sam@example.org"]);
        for GuestInfo {
            until,
            accept,
            address,
        } in &guests
        {
            let until = i64::try_from(*until).unwrap();
            assert!((before + 4..=before + 6).contains(&until), "{until}");
            // Each member is handed what the guest signed, and checks
            // it against the guest's own key.
            let keys = if address.starts_with("sam") {
                &sam_keys
            } else {
                &ana_keys
            };
            let accept = &accept;
            assert!(accept.holds(&room, &keys.identity_key()), "{accept:?}");
            assert_eq!(accept.seconds, 4);
        }
    }

    // A guest makes no link of their own: one would let them back in
    // when their time ends, for good.
    let own = JoinTicket::random();
    send_room(&mut sam.ws, pass_for(&own, None)).await;
    refused(&mut sam.ws, &room, "create_ticket", "Guests cannot invite").await;
    send_room(&mut sam.ws, pass_for(&own, Some(4))).await;
    refused(&mut sam.ws, &room, "create_ticket", "Guests cannot invite").await;
    assert_eq!(server.db.tickets(&room, None).await.unwrap().len(), 1);

    // Only the channel's admins and owners make a guest a member: not
    // the guest, not with an action of another kind, and nobody who is
    // no guest.
    let keep = |action: SignedChannelAction| RoomRequest::KeepGuest {
        room: room.clone(),
        action,
    };
    let other = ChannelAdmin::generate();
    send_room(
        &mut ana.ws,
        keep(other.act(&room, "ana@example.org", ActionKind::KeepGuest)),
    )
    .await;
    refused(
        &mut ana.ws,
        &room,
        "keep_guest",
        "Only the channel's Admins",
    )
    .await;
    send_room(&mut kim.ws, keep(admin.kick(&room, "ana@example.org"))).await;
    refused(
        &mut kim.ws,
        &room,
        "keep_guest",
        "Only the channel's Admins",
    )
    .await;
    send_room(
        &mut kim.ws,
        keep(admin.act(&room, "kim@example.org", ActionKind::KeepGuest)),
    )
    .await;
    refused(&mut kim.ws, &room, "keep_guest", "not a guest").await;
    // Kim keeps Ana, her address written as people write it.
    send_room(
        &mut kim.ws,
        keep(admin.act(&room, "Ana@Example.Org", ActionKind::KeepGuest)),
    )
    .await;
    for person in [&mut kim, &mut sam, &mut ana] {
        let guests =
            guests_of(wait_room(&mut person.ws, |e| matches!(e, RoomEvent::Passes { .. })).await);
        assert_eq!(guests.len(), 1);
        assert_eq!(guests[0].address, "sam@example.org");
    }

    // Sam's pass ends: Sam is told and put out. Kim's device, longest
    // in the room, is asked to take Sam's devices out of the group, on
    // what Sam signed. Kim, an owner, is told the key is due a move.
    let ended = wait_room_long(&mut sam.ws, |e| matches!(e, RoomEvent::GuestEnded { .. })).await;
    assert_eq!(ended, RoomEvent::GuestEnded { room: room.clone() });
    let after = hermod_server::history::now();
    assert!(
        (before + 4..=before + 9).contains(&after),
        "{before} {after}"
    );
    let due = next_due(&mut kim.ws).await;
    let RoomEvent::Due {
        carry: true,
        due: Due::GuestEnded { account, accept },
        ..
    } = due
    else {
        panic!("{due:?}");
    };
    assert_eq!(account, "sam@example.org");
    assert_eq!(*accept, sam_signed);
    for person in [&mut kim, &mut ana] {
        let passes = wait_room(&mut person.ws, |e| matches!(e, RoomEvent::Passes { .. })).await;
        assert!(guests_of(passes).is_empty());
    }

    // Sam is no member any more: the key alone opens nothing, and the
    // pass lets nobody in twice, though it has a use left. Ana stays,
    // and comes back without a ticket.
    assert_eq!(
        open_with(&mut sam, &key, None).await,
        RoomEvent::TicketRefused {
            room: room.clone(),
            why: TicketRefusal::Needed,
        }
    );
    assert_eq!(
        open_as_guest(&mut sam, &key, &pass, sam_is, 4).await,
        RoomEvent::TicketRefused {
            room: room.clone(),
            why: TicketRefusal::UsedUp,
        }
    );
    send_room(&mut ana.ws, RoomRequest::Leave { room: room.clone() }).await;
    assert!(opened(open_with(&mut ana, &key, None).await));
    // A new pass lets Sam in again, as a guest again.
    let again = JoinTicket::random();
    send_room(
        &mut kim.ws,
        staff_signed(&admin, "kim@example.org", pass_for(&again, Some(3600))),
    )
    .await;
    assert!(matches!(
        wait_room(&mut kim.ws, |e| matches!(
            e,
            RoomEvent::TicketCreated { .. }
        ))
        .await,
        RoomEvent::TicketCreated { .. }
    ));
    // A ticket that is no guest pass is not taken with a signature for
    // one: the link the device read said other than the ticket.
    assert!(opened(
        open_as_guest(&mut sam, &key, &again, sam_is, 3600).await
    ));
    let guests = guests_of(wait_room(&mut sam.ws, |e| matches!(e, RoomEvent::Passes { .. })).await);
    assert_eq!(guests.len(), 1);
    assert_eq!(guests[0].address, "sam@example.org");
}

/// A Listener hears and reads, and is refused the floor, messages and
/// nudges. The channel's signed rules list its Listeners, and a
/// listen-only ticket makes one from the moment of joining. Only the
/// channel's admins and owners change who is one, and nobody on its
/// staff is one.
#[tokio::test]
async fn a_listener_is_refused_the_floor_and_messages() {
    use hermod_proto::JoinTicket;
    use hermod_proto::moderation::Policy;
    let server = start().await;
    server.db.create_user("Bo", PASSWORD).await.unwrap();
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let mut ana = connect(&server.url, "Ana").await;
    let mut bo = connect(&server.url, "Bo").await;
    let admin = ChannelAdmin::named(&server.db, "Kim").await;
    let key = RoomKey::random();
    let room = key.id();
    // Kim is the channel's owner, under her own address.
    let roster = hermod_proto::moderation::NextRoster::first(&room).roster(vec![
        hermod_proto::moderation::Admin {
            address: "kim@example.org".into(),
            ..admin.admin()
        },
    ]);
    send_room(
        &mut kim.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: room.clone(),
            roster: admin.0.sign_roster(&roster),
            rules: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.ws).await,
        RoomEvent::PrivateChannel { room: room.clone() }
    );
    let opened = |event: RoomEvent| matches!(event, RoomEvent::Opened { .. });
    assert!(opened(open_with(&mut kim, &key, None).await));
    let ticket_for = |ticket: &JoinTicket, listener| RoomRequest::CreateTicket {
        room: room.clone(),
        hash: ticket.hash().to_vec(),
        key: ticket.key(),
        label: None,
        expires_in: None,
        uses: Some(1),
        guest: None,
        listener,
        made: 0,
        signature: Vec::new(),
    };
    let created = |e: &RoomEvent| matches!(e, RoomEvent::TicketCreated { .. });
    let listen_only = |room: &str| RoomEvent::ListenOnly {
        room: room.to_string(),
    };
    let talk = || RoomRequest::TalkStart {
        room: room.clone(),
        note: b"note".to_vec(),
        quality: hermod_proto::moderation::VoiceQuality::High,
        admin: None,
        owner: None,
    };
    let write = || RoomRequest::Message {
        room: room.clone(),
        item: hermod_proto::HistoryItem {
            epoch: 0,
            data: b"text".to_vec(),
        },
        data: b"text".to_vec(),
        owner: None,
    };
    let nudge = || RoomRequest::Nudge {
        room: room.clone(),
        data: vec![1],
        admin: None,
    };
    // Those who joined to listen, by what each of them signed.
    let listeners_of = |event: RoomEvent| match event {
        RoomEvent::Passes { listeners, .. } => listeners
            .into_iter()
            .map(|accept| {
                assert!(accept.listener);
                accept.address
            })
            .collect::<Vec<_>>(),
        other => panic!("expected passes, got {other:?}"),
    };
    let passes = |e: &RoomEvent| matches!(e, RoomEvent::Passes { .. });
    let granted = |e: &RoomEvent| matches!(e, RoomEvent::TalkGranted { .. });

    // A ticket for a member, and a listen-only one. The list tells
    // them apart.
    let (plain, listen) = (JoinTicket::random(), JoinTicket::random());
    for (ticket, listener) in [(&plain, false), (&listen, true)] {
        send_room(
            &mut kim.ws,
            staff_signed(&admin, "kim@example.org", ticket_for(ticket, listener)),
        )
        .await;
        wait_room(&mut kim.ws, created).await;
    }
    let listed = server.db.tickets(&room, None).await.unwrap();
    assert_eq!(
        listed.iter().map(|t| t.listener).collect::<Vec<_>>(),
        [false, true]
    );
    assert!(opened(open_with(&mut ana, &key, Some(&plain)).await));
    assert!(opened(open_to_listen(&mut sam, &key, &listen).await));
    // Everyone in the room is told that Sam joined to listen.
    for person in [&mut kim, &mut ana, &mut sam] {
        assert_eq!(
            listeners_of(wait_room(&mut person.ws, passes).await),
            ["sam@example.org"]
        );
    }

    // Sam gets no floor, and posts no message and no nudge.
    for request in [talk(), write(), nudge()] {
        send_room(&mut sam.ws, request).await;
        assert_eq!(answer(&mut sam).await, listen_only(&room));
    }
    // A link Sam makes is listen-only too: one that lets its holder
    // talk is refused.
    let (talks, hears) = (JoinTicket::random(), JoinTicket::random());
    send_room(&mut sam.ws, ticket_for(&talks, false)).await;
    assert!(matches!(
        answer(&mut sam).await,
        RoomEvent::Error { message, .. } if message.contains("is listen-only")
    ));
    send_room(&mut sam.ws, ticket_for(&hears, true)).await;
    assert!(created(&answer(&mut sam).await));
    let made = server
        .db
        .tickets(&room, Some("sam@example.org"))
        .await
        .unwrap();
    assert_eq!(made.len(), 1);
    assert!(made[0].listener);
    // Ana, a member, talks and writes, and Sam hears and reads it.
    send_room(&mut ana.ws, talk()).await;
    wait_room(&mut ana.ws, granted).await;
    wait_room(&mut sam.ws, |e| matches!(e, RoomEvent::TalkStarted { .. })).await;
    send_room(&mut ana.ws, RoomRequest::TalkEnd).await;
    send_room(&mut ana.ws, write()).await;
    wait_room(&mut sam.ws, |e| matches!(e, RoomEvent::Message { .. })).await;

    // Rules that someone who is not on the staff signed make nobody a
    // Listener, and a Listener is listed by the mark of an address.
    let listing = |version, listeners: Vec<String>| Policy {
        room: room.clone(),
        version,
        private: true,
        listeners,
        ..Policy::default()
    };
    let rules = |version, listeners: &[&str]| {
        listing(
            version,
            listeners
                .iter()
                .map(|l| hermod_proto::moderation::listener_mark(l))
                .collect(),
        )
    };
    let forger = ChannelAdmin::generate();
    send_room(
        &mut ana.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: forger.sign_policy(&rules(1, &["kim@example.org", "sam@example.org"])),
        },
    )
    .await;
    assert!(matches!(
        wait_room(&mut ana.ws, |e| !matches!(
            e,
            RoomEvent::TalkEnded { .. } | RoomEvent::Message { .. } | RoomEvent::TalkStarted { .. }
        ))
        .await,
        RoomEvent::Error { .. }
    ));
    // An address in place of its mark and a mark of the wrong length
    // are refused.
    for bad in ["ana@example.org", "AAAA"] {
        send_room(
            &mut kim.ws,
            RoomRequest::SetPolicy {
                room: room.clone(),
                policy: admin.sign_policy(&listing(1, vec![bad.into()])),
            },
        )
        .await;
        match wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::Error { .. })).await {
            RoomEvent::Error { message, .. } => {
                assert!(message.contains("at most 1,000 Listeners"), "{message}");
            }
            _ => unreachable!(),
        }
    }
    // So are rules that do not say the channel lives on this server
    // only: this server talks to no other.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.0.sign_policy(&Policy {
                roster: 1,
                ..rules(1, &[])
            }),
        },
    )
    .await;
    match wait_room(&mut kim.ws, |e| matches!(e, RoomEvent::Error { .. })).await {
        RoomEvent::Error { message, .. } => {
            assert!(message.contains("lives on this server only"), "{message}");
        }
        _ => unreachable!(),
    }
    let stored = |server: &Server| {
        let (db, room) = (server.db.clone(), room.clone());
        async move {
            let (_, state) = db.channel_by_room(&room).await.unwrap().unwrap();
            state
                .and_then(|c| c.rules_for(&room, None))
                .map(|p| p.listeners)
                .unwrap_or_default()
        }
    };
    assert!(stored(&server).await.is_empty());

    // Kim, the owner, makes Ana a Listener in the rules, and lists Sam
    // and herself too. The rules say it for Sam from here on, so the
    // server forgets his ticket. Kim is on the staff, and no Listener.
    // Ana is talking as it happens: she loses the floor at once, and
    // is told why.
    send_room(&mut ana.ws, talk()).await;
    wait_room(&mut ana.ws, granted).await;
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(
                1,
                &["Ana@example.org", "sam@example.org", "kim@example.org"],
            )),
        },
    )
    .await;
    match wait_room(&mut ana.ws, |e| matches!(e, RoomEvent::TalkEnded { .. })).await {
        RoomEvent::TalkEnded { reason, .. } => assert_eq!(
            reason.as_deref(),
            Some("you are a Listener in this channel now")
        ),
        _ => unreachable!(),
    }
    for person in [&mut kim, &mut ana, &mut sam] {
        wait_room(&mut person.ws, |e| {
            matches!(e, RoomEvent::ChannelChanged { .. })
        })
        .await;
        assert!(listeners_of(wait_room(&mut person.ws, passes).await).is_empty());
    }
    assert_eq!(stored(&server).await.len(), 3);
    for person in [&mut ana, &mut sam] {
        for request in [talk(), write(), nudge()] {
            send_room(&mut person.ws, request).await;
            assert_eq!(answer(person).await, listen_only(&room));
        }
    }
    send_room(&mut kim.ws, talk()).await;
    wait_room(&mut kim.ws, granted).await;
    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;

    // Kim makes Sam a member again: he talks and writes. Ana stays a
    // Listener.
    send_room(
        &mut kim.ws,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(2, &["ana@example.org"])),
        },
    )
    .await;
    wait_room(&mut sam.ws, |e| {
        matches!(e, RoomEvent::ChannelChanged { .. })
    })
    .await;
    send_room(&mut sam.ws, talk()).await;
    wait_room(&mut sam.ws, granted).await;
    send_room(&mut sam.ws, RoomRequest::TalkEnd).await;
    send_room(&mut sam.ws, write()).await;
    wait_room(&mut sam.ws, |e| matches!(e, RoomEvent::Message { .. })).await;
    send_room(&mut ana.ws, talk()).await;
    assert_eq!(
        wait_room(&mut ana.ws, |e| matches!(e, RoomEvent::ListenOnly { .. })).await,
        listen_only(&room)
    );

    // Bo joins with a listen-only ticket. Only an admin or owner makes
    // him a member: not Bo, and not a signature that names someone
    // else.
    let late = JoinTicket::random();
    send_room(
        &mut kim.ws,
        staff_signed(&admin, "kim@example.org", ticket_for(&late, true)),
    )
    .await;
    wait_room(&mut kim.ws, created).await;
    assert!(opened(open_to_listen(&mut bo, &key, &late).await));
    assert_eq!(
        listeners_of(wait_room(&mut bo.ws, passes).await),
        ["bo@example.org"]
    );
    send_room(&mut bo.ws, talk()).await;
    assert_eq!(answer(&mut bo).await, listen_only(&room));
    let clear = |by: &ChannelAdmin, who: &str| RoomRequest::ClearListener {
        room: room.clone(),
        action: by.act(&room, who, ActionKind::ClearListener),
    };
    send_room(&mut bo.ws, clear(&forger, "bo@example.org")).await;
    refused(
        &mut bo.ws,
        &room,
        "clear_listener",
        "Only the channel's Admins",
    )
    .await;
    // One for someone who joined with no such ticket changes nothing.
    send_room(&mut kim.ws, clear(&admin, "sam@example.org")).await;
    assert_eq!(
        listeners_of(wait_room(&mut kim.ws, passes).await),
        ["bo@example.org"]
    );
    send_room(&mut bo.ws, talk()).await;
    assert_eq!(answer(&mut bo).await, listen_only(&room));
    send_room(&mut kim.ws, clear(&admin, "Bo@example.org")).await;
    wait_room(
        &mut bo.ws,
        |e| matches!(e, RoomEvent::Passes { listeners, .. } if listeners.is_empty()),
    )
    .await;
    send_room(&mut bo.ws, talk()).await;
    wait_room(&mut bo.ws, granted).await;
}

/// The next due a connection was told of, waiting for it.
async fn next_due(ws: &mut Ws) -> RoomEvent {
    loop {
        if let Some(due) = ws.dues.pop_front() {
            return due;
        }
        assert!(ws.pull(Duration::from_secs(15)).await, "no due came");
    }
}

/// A device that was not connected when its account left a channel
/// sends its signed leave later, without the room open: it is due to
/// those still there. A leave from an account that was never a member
/// is not.
#[tokio::test]
async fn a_late_leave_is_taken_from_an_account_that_left() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let club = plain_channel(&mut kim, "Club").await;
    let mut sam = connect(&server.url, "Sam").await;
    sam.open(&club).await;
    let sam_id = server.db.find_user("Sam").await.unwrap().unwrap().id;
    let mut ana = connect(&server.url, "Ana").await;
    let leave = |leaf| RoomRequest::LeaveChannel {
        room: club.id(),
        leave: Some(hermod_proto::due::SignedLeave {
            room: club.id(),
            group: b"group".to_vec(),
            leaf,
            at: 1,
            signature: vec![1; 64],
        }),
    };
    send_room(
        &mut sam.ws,
        RoomRequest::LeaveChannel {
            room: club.id(),
            leave: None,
        },
    )
    .await;
    for _ in 0..200 {
        if !server.db.is_member(&club.id(), sam_id).await.unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    send_room(&mut ana.ws, leave(9)).await;
    send_room(&mut sam.ws, leave(3)).await;
    let due = next_due(&mut kim.ws).await;
    let RoomEvent::Due {
        carry: true,
        due: Due::Left { leave },
        ..
    } = due
    else {
        panic!("{due:?}");
    };
    assert_eq!(leave.leaf, 3);
}

/// An account signs a new list of its devices: the device longest in
/// each room the account is in is asked to take out the devices not on
/// it. The same list again asks nothing.
#[tokio::test]
async fn a_new_device_list_is_due_in_the_accounts_rooms() {
    use hermod_proto::keys::DeviceEntry;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let admin = ChannelAdmin::local(&server.db).await;
    send_room(
        &mut kim.ws,
        RoomRequest::ChannelCreate {
            federated: false,
            name: "Hiking".into(),
            roster: Some(admin.first(&channel_room("Hiking"))),
            rules: None,
        },
    )
    .await;
    recv_room(&mut kim.ws).await;
    let channel = RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
    kim.open(&channel).await;
    sam.open(&channel).await;
    let secret = with_identity(&mut sam).await;
    let list = secret.sign_device_list(
        "sam@example.org",
        1,
        vec![DeviceEntry {
            device: "sam-device".into(),
            key: vec![1; 32],
        }],
    );
    for _ in 0..2 {
        send(
            &mut sam.ws,
            ClientMessage::SetDeviceList { list: list.clone() },
        )
        .await;
        wait_for(&mut sam.ws, |m| {
            matches!(m, ServerMessage::Devices { .. }).then_some(())
        })
        .await;
    }
    let RoomEvent::Due {
        room,
        carry: true,
        due: Due::Devices { address, list: due },
        ..
    } = next_due(&mut kim.ws).await
    else {
        panic!("not a due of Sam's devices");
    };
    assert_eq!(room, channel.id());
    assert_eq!(address, "sam@example.org");
    assert_eq!(due, list);
    // Once only, and Sam's own device is not asked.
    while kim.ws.pull(Duration::from_millis(300)).await {}
    assert!(kim.ws.dues.is_empty(), "{:?}", kim.ws.dues);
    assert!(sam.ws.dues.is_empty(), "{:?}", sam.ws.dues);
}

/// Sam's device joins the room Kim made: it opens it, fetches the
/// GroupInfo and the tree, and sends its commit, which the server holds
/// while Kim talks.
async fn join_while_kim_talks(kim: &mut Person, sam: &mut Person, key: &RoomKey) -> u32 {
    kim.open(key).await;
    send_room(
        &mut kim.ws,
        RoomRequest::Create {
            room: key.id(),
            group_info: b"info 0".to_vec(),
            closable: true,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Accepted { epoch: 0, .. }
    ));
    sam.open(key).await;
    recv_room(&mut kim.ws).await; // Sam opened it
    let stream = kim.talk_start(key, b"").await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkStarted { .. }
    ));
    send_room(
        &mut sam.ws,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::State {
            group_info: Some(_),
            ..
        }
    ));
    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Tree { more: false, .. }
    ));
    send_room(
        &mut sam.ws,
        RoomRequest::Commit {
            room: key.id(),
            epoch: 0,
            commit: b"sam joins".to_vec(),
            group_info: b"info 1".to_vec(),
            dues: Vec::new(),
        },
    )
    .await;
    stream
}

/// A device's join that comes during someone's voice message lands
/// after it ends: the members hear the whole message with the keys it
/// began with.
#[tokio::test]
async fn a_join_during_a_voice_message_lands_after_it_ends() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    let stream = join_while_kim_talks(&mut kim, &mut sam, &key).await;
    quiet(&mut sam.ws).await;
    quiet(&mut kim.ws).await;

    send_room(&mut kim.ws, RoomRequest::TalkEnd).await;
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkEnded {
            room: key.id(),
            stream,
            reason: None,
        }
    );
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Accepted {
            room: key.id(),
            epoch: 1
        }
    );
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::Committed { epoch: 0, .. }
    ));
}

/// A talk that goes on to the talk time limit holds a join no longer
/// than the limit.
#[tokio::test]
async fn a_talk_at_the_limit_holds_a_join_no_longer() {
    let limit = Duration::from_secs(1);
    let server = start_with(Config {
        domain: "example.org".into(),
        max_talk: limit,
        ..Config::default()
    })
    .await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    let started = std::time::Instant::now();
    join_while_kim_talks(&mut kim, &mut sam, &key).await;

    assert!(matches!(
        recv_room(&mut sam.ws).await,
        RoomEvent::TalkEnded {
            reason: Some(_),
            ..
        }
    ));
    assert_eq!(
        recv_room(&mut sam.ws).await,
        RoomEvent::Accepted {
            room: key.id(),
            epoch: 1
        }
    );
    // The server looks four times a second.
    assert!(started.elapsed() < limit + Duration::from_secs(1));
}

/// What the directory gives of an account is in the server's key log, and
/// the proof of it checks out as a device checks it: the keys and list
/// logged under the account's tag, the log grown from the size the device
/// kept, and the same log after the server starts again.
#[tokio::test]
async fn the_key_log_proves_what_the_directory_gives() {
    use hermod_proto::keylog::{self, Entry, Frontier};
    use hermod_proto::keys::DeviceEntry;
    let server = start().await;
    let secret = AccountSecret::generate();
    let (mut pc, _) = login_as(&server.url, "Kim", "kim-pc-0001").await;
    let list = |version: u64| {
        secret.sign_device_list(
            "kim@example.org",
            version,
            (1..=version)
                .map(|n| DeviceEntry {
                    device: format!("kim-pc-000{n}"),
                    key: vec![n as u8; 32],
                })
                .collect(),
        )
    };
    let devices_now = |m| match m {
        ServerMessage::Devices { device_list, .. } => Some(device_list),
        _ => None,
    };
    send(
        &mut pc,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
            device: None,
            device_list: Some(list(1)),
        },
    )
    .await;
    assert_eq!(wait_for(&mut pc, devices_now).await, Some(list(1)));

    let (mut sam, welcome) = login_as(&server.url, "Sam", "sam-pc-0001").await;
    let ServerMessage::Welcome { server_keys, .. } = welcome else {
        unreachable!()
    };
    let lookup = |log_size| RoomRequest::Directory {
        name: "Kim".into(),
        fresh: false,
        log_size,
    };
    let entry_of = |event| match event {
        RoomEvent::DirectoryEntry {
            identity,
            device_list,
            log,
            ..
        } => (
            identity.unwrap(),
            device_list.unwrap(),
            log.expect("a proof"),
        ),
        other => panic!("{other:?}"),
    };
    send_room(&mut sam, lookup(None)).await;
    let (identity, listed, proof) = entry_of(recv_room(&mut sam).await);
    let known = proof
        .check(
            "example.org",
            "kim@example.org",
            &identity,
            Some(&listed),
            &server_keys,
            None,
        )
        .expect("it checks out");
    // The start, the hub's proposer, Kim's keys and Kim's list.
    assert_eq!(known.head.size, 4);
    let now = || {
        i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    };
    let challenge = keylog::Discovery::begin("example.org", Some(&known), None, now()).unwrap();
    send_room(
        &mut sam,
        RoomRequest::Group {
            action: Box::new(hermod_proto::wire::Request::Proposer {
                lookup: challenge.request().clone(),
            }),
        },
    )
    .await;
    let RoomEvent::Group { answer } = recv_room(&mut sam).await else {
        panic!("missing proposer answer")
    };
    let hermod_proto::wire::Event::Proposer { proof: reply } = *answer else {
        panic!("wrong proposer answer")
    };
    let proposer = challenge
        .verify(&reply, &server_keys[0].origin("example.org"), now())
        .unwrap();
    assert_eq!(proposer.active().unwrap().generation, 1);
    assert_eq!(proposer.log().head.root, known.head.root);
    // Not for Sam.
    assert!(
        proof
            .check(
                "example.org",
                "sam@example.org",
                &identity,
                Some(&listed),
                &server_keys,
                None
            )
            .is_err()
    );

    // A new list is logged; the next answer grows from the head kept.
    send(&mut pc, ClientMessage::SetDeviceList { list: list(2) }).await;
    assert_eq!(wait_for(&mut pc, devices_now).await, Some(list(2)));
    send_room(&mut sam, lookup(Some(known.head.size))).await;
    let (identity, listed, proof) = entry_of(recv_room(&mut sam).await);
    assert_eq!(listed, list(2));
    let kept = proof
        .check(
            "example.org",
            "kim@example.org",
            &identity,
            Some(&listed),
            &server_keys,
            Some(&known),
        )
        .expect("the log grew");
    assert_eq!(kept.head.size, 5);

    // The entries add up to the head, and three are under Kim's tag.
    send_room(
        &mut sam,
        RoomRequest::LogEntries {
            from: 0,
            frontier: false,
        },
    )
    .await;
    let RoomEvent::LogEntries { head, entries, .. } = recv_room(&mut sam).await else {
        panic!()
    };
    let mut frontier = Frontier::default();
    for entry in &entries {
        frontier.push(entry);
    }
    assert!(frontier.matches(&head) && head.holds("example.org", &server_keys));
    let kims = entries
        .iter()
        .filter_map(|e| Entry::from_bytes(e))
        .filter(|e| e.tag() == Some(proof.tag.as_slice()))
        .count();
    assert_eq!(kims, 3);
    assert!(
        matches!(Entry::from_bytes(&entries[1]),Some(Entry::Proposer{ proposer }) if proposer.domain=="example.org" && proposer.generation==1)
    );
    // The frontier alone, where a first device starts.
    send_room(
        &mut sam,
        RoomRequest::LogEntries {
            from: 0,
            frontier: true,
        },
    )
    .await;
    let RoomEvent::LogEntries {
        head,
        frontier: Some(given),
        ..
    } = recv_room(&mut sam).await
    else {
        panic!()
    };
    assert!(given.checked().expect("well formed").matches(&head));

    // Two heads of one log, against the newest.
    send_room(
        &mut sam,
        RoomRequest::LogConsistency {
            domain: "example.org".into(),
            sizes: vec![known.head.size, 99],
        },
    )
    .await;
    let RoomEvent::LogConsistency {
        head: Some(head),
        proofs,
        ..
    } = recv_room(&mut sam).await
    else {
        panic!()
    };
    assert!(keylog::consistent(&known.head, &head, &proofs[0]));
    assert!(
        proofs[1].is_empty(),
        "no proof for a size bigger than the log"
    );

    // The server starts again on the same database: the same log.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let again = format!("ws://{}/ws", listener.local_addr().unwrap());
    tokio::spawn(serve_with(
        listener,
        Config {
            domain: "example.org".into(),
            ..Config::default()
        },
        server.db.clone(),
        None,
    ));
    let (mut sam, _) = login_as(&again, "Sam", "sam-pc-0001").await;
    send_room(&mut sam, lookup(Some(kept.head.size))).await;
    let (identity, listed, proof) = entry_of(recv_room(&mut sam).await);
    let after = proof
        .check(
            "example.org",
            "kim@example.org",
            &identity,
            Some(&listed),
            &server_keys,
            Some(&kept),
        )
        .expect("the same log");
    assert_eq!(after.head.root, kept.head.root);
}

/// An empty capacity count cannot authorize deletion, even for a
/// private channel. The place in the creator's quota lasts until close.
#[tokio::test]
async fn only_deletion_frees_an_empty_private_channel() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let (admin, den) = (ChannelAdmin::local(&server.db).await, RoomKey::random());
    private_channel(&mut kim, &den, &admin).await;
    kim.open(&den).await;
    let open = plain_channel(&mut kim, "Club").await;
    let leave = |room: &RoomKey| RoomRequest::LeaveChannel {
        room: room.id(),
        leave: None,
    };
    send_room(&mut kim.ws, leave(&open)).await;
    send_room(&mut kim.ws, leave(&den)).await;
    // The reply follows both leave requests on the same socket.
    let (_, private) = channel_limits(&mut kim.ws).await;
    assert_eq!(private.used, 1);
    for room in [den.id(), open.id()] {
        assert_eq!(server.db.member_status(&room, 0).await.unwrap(), (0, false));
        assert!(server.db.channel_by_room(&room).await.unwrap().is_some());
    }
    assert!(server.db.close_channel(&den.id()).await.unwrap().is_some());
    assert!(server.db.close_channel(&den.id()).await.unwrap().is_none());
    assert!(
        server
            .db
            .channel_by_room(&den.id())
            .await
            .unwrap()
            .is_none()
    );
    let (_, private) = channel_limits(&mut kim.ws).await;
    assert_eq!(private.used, 0);
}
