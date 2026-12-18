//! Two or three real servers on local ports, under `.test` names, each
//! with WebSocket clients logged in as the apps are: what people on one
//! server can do with people on the others.

#[path = "federation/groups.rs"]
mod groups;
#[path = "common/owner.rs"]
mod owner;
#[path = "common/public.rs"]
mod public;

use std::collections::VecDeque;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hermod_e2ee::{AccountSecret, RoomKey};
use hermod_proto::due::{ActionKind, Due, SignedChannelAction};
use hermod_proto::federation::{Delivery, DeliveryItem, LinkFrame};
use hermod_proto::{
    AudioDown, AudioUp, BlockTarget, ClientMessage, LookupProblem, PROTOCOL_VERSION, PushEvent,
    RoomEvent, RoomRequest, ServerMessage, TurnInfo,
};
use hermod_server::config::FederationSection;
use hermod_server::db::Db;
use hermod_server::{Config, serve_with};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config};

const ORG: &str = "example.org.hermod.test";
const NET: &str = "example.net.hermod.test";
/// A server nothing listens at.
const COM: &str = "example.com.hermod.test";
const EDU: &str = "example.edu.hermod.test";
const PASSWORD: &str = "test password";
const WAIT: Duration = Duration::from_secs(5);
const NO_ACCESS: &str = "You do not have access to that conversation.";

/// A running server.
struct Server {
    domain: &'static str,
    url: String,
    db: Db,
    config: Config,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Starts servers for `domains`, each knowing where the others are, with
/// accounts Kim, Sam and Ana on each. `change` adjusts each one's
/// federation settings.
async fn servers(
    domains: &[&'static str],
    change: impl Fn(&str, &mut FederationSection),
) -> Vec<Server> {
    let mut listeners = Vec::new();
    for _ in domains {
        listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let bases: Vec<String> = listeners
        .iter()
        .map(|l| format!("http://{}", l.local_addr().unwrap()))
        .collect();
    let mut started = Vec::new();
    for (n, listener) in listeners.into_iter().enumerate() {
        let mut federation = FederationSection {
            enabled: true,
            endpoint: Some(format!("{}/s2s/1", bases[n])),
            test_peers: domains
                .iter()
                .zip(&bases)
                .filter(|(domain, _)| **domain != domains[n])
                .map(|(domain, base)| (domain.to_string(), base.clone()))
                .chain([(COM.to_string(), "http://127.0.0.1:9".to_string())])
                .collect(),
            ..FederationSection::default()
        };
        // Nobody here is new to anybody: the limits are the full ones.
        federation.limits.new_peer_percent = 100;
        change(domains[n], &mut federation);
        let config = Config {
            domain: domains[n].into(),
            session_check: Duration::from_millis(50),
            push_allow_local: true,
            // Voice between servers goes over QUIC and nothing else.
            quic: Some(hermod_server::QuicConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                host: None,
                cert: None,
                key: None,
            }),
            federation,
            // Everyone may list a private channel.
            channels: hermod_proto::ChannelRules {
                public: hermod_proto::ChannelMakers::Everyone,
                ..Default::default()
            },
            ..Config::default()
        };
        let db = Db::open_in_memory().await.unwrap();
        for name in ["Kim", "Sam", "Ana"] {
            db.create_user(name, PASSWORD).await.unwrap();
        }
        let url = format!("ws://{}/ws", listener.local_addr().unwrap());
        let task = tokio::spawn({
            let (config, db) = (config.clone(), db.clone());
            async move {
                serve_with(listener, config, db, None).await.unwrap();
            }
        });
        started.push(Server {
            domain: domains[n],
            url,
            db,
            config,
            task,
        });
    }
    started
}

/// Someone logged in, keeping what arrived while the test waited for
/// something else.
struct Person {
    phone: Option<Box<groups::Phone>>,
    origin: Option<hermod_proto::federation::ServerKey>,
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    account: VecDeque<ServerMessage>,
    room: VecDeque<RoomEvent>,
    /// The audio frames that came.
    audio: VecDeque<Vec<u8>>,
    /// What the server gave this connection to sign with.
    challenge: Vec<u8>,
    /// The account's address, as addresses are compared.
    address: String,
    /// The account's secret, if it published keys
    /// ([`Person::with_keys`]).
    secret: Option<AccountSecret>,
    /// Whether the connection was told yet that its account is local to
    /// the server ([`told_local`]).
    told_local: bool,
}

/// The join ticket these tests use for the invite-only channel of
/// `key`: always the same for a room, so every helper that opens a room
/// can send it. [`let_in`] makes it one the server knows.
fn test_ticket(key: &RoomKey) -> hermod_proto::JoinTicket {
    let bytes = hermod_proto::keys::hashed("test ticket", &[key.id().as_bytes()]);
    hermod_proto::JoinTicket::from_text(&hermod_proto::to_b64(&bytes[..16])).unwrap()
}

/// What makes [`test_ticket`] let any number of accounts into the
/// invite-only channel of `key`, sent by one who has it open.
/// `request`, a `create_ticket`, signed as the device of the account at
/// `by` signs it: over the room, the maker, the ticket's hash, every
/// one of its terms and the time.
fn staff_signed(secret: &AccountSecret, by: &str, request: RoomRequest) -> RoomRequest {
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
    // By the clock itself: `unix_now` runs ahead of it.
    let made = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = secret.sign_ticket(&room, by, (&hash, &key), &terms, made);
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

impl Person {
    /// Logs in as `name` on `server` with device `device`.
    async fn login(server: &Server, name: &str, device: &str) -> Person {
        // Each frame goes when it is sent, as an app's do: not held back
        // to go with the next.
        let (ws, _) = connect_async_with_config(&server.url, None, true)
            .await
            .unwrap();
        let mut person = Person {
            ws,
            phone: None,
            origin: None,
            account: VecDeque::new(),
            room: VecDeque::new(),
            audio: VecDeque::new(),
            challenge: Vec::new(),
            address: hermod_proto::address_key(name, server.domain),
            secret: None,
            told_local: false,
        };
        let (client, request) = hermod_opaque::login_start(PASSWORD).unwrap();
        person
            .send(ClientMessage::LoginStart {
                username: name.into(),
                request,
                protocol: PROTOCOL_VERSION,
                device: None,
                key_device: Some(device.into()),
            })
            .await;
        let ServerMessage::LoginChallenge { response } = person.next().await else {
            panic!("no login challenge");
        };
        let finalization = client.finish(PASSWORD, &response).unwrap();
        person
            .send(ClientMessage::LoginFinish { finalization })
            .await;
        let ServerMessage::Welcome { server_keys, .. } = person.next().await else {
            panic!("no welcome")
        };
        person.origin = server_keys
            .into_iter()
            .find(|k| k.valid_at(hermod_server::history::now()));
        person
    }

    /// Logs in and publishes keys for the account, as its first device
    /// does.
    async fn with_keys(server: &Server, name: &str) -> (Person, AccountSecret) {
        let device = format!("{}-device", name.to_lowercase());
        let mut person = Person::login(server, name, &device).await;
        let secret = person.publish_keys().await;
        (person, secret)
    }

    /// Publishes keys for the account, as its first device does. An
    /// invite-only channel takes a new member only with the account's
    /// signature for the ticket, which is checked against them.
    async fn publish_keys(&mut self) -> AccountSecret {
        let secret = AccountSecret::generate();
        self.send(ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            device: None,
            device_list: None,
        })
        .await;
        self.wait(|m| matches!(m, ServerMessage::Devices { .. }).then_some(()))
            .await;
        self.secret = Some(secret.clone());
        secret
    }

    /// What this account's device signs to join the room of `key` with
    /// `ticket`, a guest pass of `seconds` if that is not 0, and
    /// listen-only if `listener`. None for an account without keys.
    fn accept(
        &self,
        key: &RoomKey,
        ticket: &hermod_proto::JoinTicket,
        seconds: u32,
        listener: bool,
    ) -> Option<hermod_proto::JoinAccept> {
        // By the clock itself: `unix_now` runs ahead of it.
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        self.secret.as_ref().map(|secret| {
            secret.sign_join_accept(&key.id(), &self.address, ticket, seconds, listener, at)
        })
    }

    async fn send(&mut self, msg: ClientMessage) {
        self.ws
            .send(Message::Text(msg.to_json().into()))
            .await
            .unwrap();
    }

    /// Sends `request`. A `create_ticket` that the test did not sign
    /// gets the time and a signature, as every device gives one: the
    /// account's own if it has keys. The hub keeps a member's signature
    /// as it comes, and these tests have no devices that check it.
    async fn ask(&mut self, request: RoomRequest) {
        let request = match request {
            RoomRequest::CreateTicket {
                made: 0,
                ref signature,
                ..
            } if signature.is_empty() => {
                let secret = self.secret.clone().unwrap_or_else(AccountSecret::generate);
                staff_signed(&secret, &self.address, request)
            }
            other => other,
        };
        self.send(ClientMessage::Room { request }).await;
    }

    /// Reads one more message into the queues. False if none came.
    async fn pull(&mut self, wait: Duration) -> bool {
        loop {
            let msg = match tokio::time::timeout(wait, self.ws.next()).await {
                Err(_) => return false,
                Ok(msg) => msg.expect("connection closed").unwrap(),
            };
            match msg {
                Message::Text(t) => match ServerMessage::from_json(t.as_str()).unwrap() {
                    ServerMessage::Room {
                        event: RoomEvent::Ready { challenge },
                    } => self.challenge = challenge,
                    ServerMessage::Room { event } => self.room.push_back(event),
                    // Said when another device of the account comes or
                    // goes: no test here reads it.
                    ServerMessage::AccountConnections { .. } => {}
                    other => self.account.push_back(other),
                },
                Message::Binary(frame) => self.audio.push_back(frame.to_vec()),
                Message::Ping(_) | Message::Pong(_) => continue,
                other => panic!("unexpected {other:?}"),
            }
            return true;
        }
    }

    /// The next account message.
    async fn next(&mut self) -> ServerMessage {
        loop {
            if let Some(msg) = self.account.pop_front() {
                return msg;
            }
            assert!(self.pull(WAIT).await, "timed out waiting for a message");
        }
    }

    /// The next account message `pick` takes.
    async fn wait<T>(&mut self, mut pick: impl FnMut(ServerMessage) -> Option<T>) -> T {
        loop {
            let msg = self.next().await;
            if let ServerMessage::Error { message } = &msg {
                panic!("unexpected error: {message}");
            }
            if let Some(found) = pick(msg) {
                return found;
            }
        }
    }

    /// The next room event.
    async fn event(&mut self) -> RoomEvent {
        loop {
            if let Some(event) = self.room.pop_front() {
                return event;
            }
            assert!(self.pull(WAIT).await, "timed out waiting for a room event");
        }
    }

    /// The next error the account is told.
    async fn error(&mut self) -> String {
        loop {
            if let ServerMessage::Error { message } = self.next().await {
                return message;
            }
        }
    }

    /// Why the server did not take the report with this id.
    async fn not_taken(&mut self, report: &str) -> String {
        self.wait(|m| match m {
            ServerMessage::ReportRefused { id, reason } => {
                assert_eq!(id, report);
                Some(reason)
            }
            ServerMessage::Error { message } => panic!("a plain error: {message}"),
            _ => None,
        })
        .await
    }

    /// The sealed notes in the next inbox message, without the padding
    /// [`Person::deliver`] gave them.
    async fn notes(&mut self) -> Vec<Vec<u8>> {
        let unpadded = |mut data: Vec<u8>| {
            assert_eq!(data.len(), hermod_proto::MAX_NOTE);
            while data.last() == Some(&0) {
                data.pop();
            }
            data
        };
        self.wait(|m| match m {
            ServerMessage::Inbox { items } => {
                Some(items.into_iter().map(|i| unpadded(i.data)).collect())
            }
            _ => None,
        })
        .await
    }

    /// Asserts that no note arrives for a short while.
    async fn no_note(&mut self) {
        while self.pull(Duration::from_millis(300)).await {}
        assert!(
            !self
                .account
                .iter()
                .any(|m| matches!(m, ServerMessage::Inbox { .. })),
            "a note arrived: {:?}",
            self.account
        );
    }

    /// Blocks or unblocks, and gives the lists the server answers with.
    async fn block(&mut self, who: BlockTarget, blocked: bool) -> (Vec<String>, Vec<String>) {
        self.send(ClientMessage::Block { who, blocked }).await;
        self.wait(|m| match m {
            ServerMessage::Blocked { people, domains } => Some((people, domains)),
            _ => None,
        })
        .await
    }

    /// The next room event `pick` takes; the others are dropped.
    async fn find<T>(&mut self, mut pick: impl FnMut(RoomEvent) -> Option<T>) -> T {
        loop {
            let event = self.event().await;
            if let RoomEvent::Error { message, .. } = &event {
                panic!("unexpected error: {message}");
            }
            if let Some(found) = pick(event) {
                return found;
            }
        }
    }

    /// Asserts that no room event arrives for a short while.
    async fn quiet(&mut self) {
        while self.pull(Duration::from_millis(300)).await {}
        assert!(self.room.is_empty(), "room events arrived: {:?}", self.room);
        assert!(self.audio.is_empty(), "audio arrived");
    }

    /// Asks for the floor, for a turn `token` deletes once it is
    /// stored, and gives the stream this connection was granted.
    async fn talk(&mut self, key: &RoomKey, note: &[u8], token: &[u8]) -> u32 {
        self.talk_at(
            key,
            note,
            token,
            hermod_proto::moderation::VoiceQuality::High,
        )
        .await
    }

    /// As [`Person::talk`], for a talk that says it goes at `quality`.
    async fn talk_at(
        &mut self,
        key: &RoomKey,
        note: &[u8],
        token: &[u8],
        quality: hermod_proto::moderation::VoiceQuality,
    ) -> u32 {
        use sha2::Digest;
        self.ask(RoomRequest::TalkStart {
            room: key.id(),
            note: note.to_vec(),
            quality,
            admin: None,
            owner: Some(sha2::Sha256::digest(token).to_vec()),
        })
        .await;
        self.find(|e| match e {
            RoomEvent::TalkGranted { stream, .. } => Some(stream),
            _ => None,
        })
        .await
    }

    /// Sends audio frames numbered `seqs`, each 20 bytes of `fill`.
    async fn frames(&mut self, seqs: std::ops::Range<u32>, fill: u8) {
        for seq in seqs {
            let frame = AudioUp {
                seq,
                payload: vec![fill; 20],
            };
            self.ws
                .send(Message::Binary(frame.encode().into()))
                .await
                .unwrap();
        }
    }

    /// The next audio frame.
    async fn hears_audio(&mut self) -> AudioDown {
        loop {
            if let Some(frame) = self.audio.pop_front() {
                return AudioDown::decode(&frame).unwrap();
            }
            assert!(self.pull(WAIT).await, "timed out waiting for audio");
        }
    }

    /// Hears frames numbered `seqs` of `fill` on `stream`, in order, and
    /// nothing else.
    async fn hears_frames(&mut self, stream: u32, seqs: std::ops::Range<u32>, fill: u8) {
        for seq in seqs {
            assert_eq!(
                self.hears_audio().await,
                AudioDown {
                    stream,
                    seq,
                    payload: vec![fill; 20]
                }
            );
        }
    }

    /// The next turn someone else starts: its stream here, and who.
    async fn started(&mut self) -> (u32, u32) {
        self.find(|e| match e {
            RoomEvent::TalkStarted { stream, from, .. } => Some((stream, from)),
            _ => None,
        })
        .await
    }

    /// The stream of the next turn that ends, and why the server ended
    /// it, if it did.
    async fn ended(&mut self) -> (u32, Option<String>) {
        self.find(|e| match e {
            RoomEvent::TalkEnded { stream, reason, .. } => Some((stream, reason)),
            _ => None,
        })
        .await
    }

    /// The next voice message this person's server says it stored.
    async fn stored(&mut self) -> TurnInfo {
        self.find(|e| match e {
            RoomEvent::TurnStored { turn, .. } => Some(turn),
            _ => None,
        })
        .await
    }

    /// The voice messages this person's server keeps of the room.
    async fn missed(&mut self, key: &RoomKey) -> Vec<TurnInfo> {
        self.ask(RoomRequest::Missed {
            room: key.id(),
            after: 0,
        })
        .await;
        self.find(|e| match e {
            RoomEvent::Missed { turns, .. } => Some(turns),
            _ => None,
        })
        .await
    }

    /// Makes [`test_ticket`] one that lets people into the invite-only
    /// channel of `key`, which this person has open, as someone on the
    /// channel's staff with the key of `secret`: their ticket counts
    /// only signed.
    async fn make_ticket_as(&mut self, key: &RoomKey, secret: &AccountSecret) {
        let request = staff_signed(secret, &self.address, let_in_request(key));
        self.ask(request).await;
        self.find(|e| matches!(e, RoomEvent::TicketCreated { .. }).then_some(()))
            .await;
    }

    /// Asks to open the room of `key`: on this person's own server, or
    /// through it on `hub`.
    async fn ask_open(&mut self, key: &RoomKey, hub: Option<&str>) {
        self.ask_open_with(key, hub, &test_ticket(key)).await;
    }

    /// As [`Person::ask_open`], with `ticket`.
    async fn ask_open_with(
        &mut self,
        key: &RoomKey,
        hub: Option<&str>,
        ticket: &hermod_proto::JoinTicket,
    ) {
        while self.challenge.is_empty() {
            assert!(self.pull(WAIT).await, "no challenge");
        }
        let request = match hub {
            None => RoomRequest::Open {
                room: key.id(),
                hub: None,
                at: None,
                auth_key: key.auth_key(),
                proof: key.prove(&self.challenge),
                watch: None,
                accept: self.accept(key, ticket, 0, false),
                keep: None,
            },
            Some(hub) => {
                let at = unix_now();
                RoomRequest::Open {
                    room: key.id(),
                    hub: Some(hub.into()),
                    at: Some(at),
                    auth_key: key.auth_key(),
                    proof: key.prove_remote(&self.challenge, hub, &self.address, at),
                    watch: None,
                    accept: self.accept(key, ticket, 0, false),
                    keep: None,
                }
            }
        };
        self.ask(request).await;
    }

    /// Opens the room of `key` and gives this connection's number in
    /// it, the others' numbers, and the newest stored item's number.
    async fn open(&mut self, key: &RoomKey, hub: Option<&str>) -> (u32, Vec<u32>, u64) {
        self.ask_open(key, hub).await;
        self.find(|e| match e {
            RoomEvent::Opened {
                sub, others, last, ..
            } => Some((sub, others, last)),
            _ => None,
        })
        .await
    }

    /// Sends a sealed text message that `token` deletes: `data` goes
    /// out live, and its history item, which servers keep, says so in
    /// the given epoch ([`Person::history`]).
    async fn say(&mut self, key: &RoomKey, epoch: u64, data: &[u8], token: &[u8]) {
        use sha2::Digest;
        self.ask(RoomRequest::Message {
            room: key.id(),
            item: hermod_proto::HistoryItem {
                epoch,
                data: [KEPT, data].concat(),
            },
            data: data.to_vec(),
            owner: Some(sha2::Sha256::digest(token).to_vec()),
        })
        .await;
    }

    /// The next message in the room: its number here and what it holds.
    async fn hears(&mut self) -> (u64, Vec<u8>) {
        self.find(|e| match e {
            RoomEvent::Message { seq, data, .. } => Some((seq, data)),
            _ => None,
        })
        .await
    }

    /// What this person's server keeps of the room, as (number, data):
    /// the history items [`Person::say`] sent, as it said them.
    async fn history(&mut self, key: &RoomKey, epoch: u64) -> Vec<(u64, Vec<u8>)> {
        self.ask(RoomRequest::History {
            room: key.id(),
            after: 0,
            limit: 50,
        })
        .await;
        self.find(|e| match e {
            RoomEvent::History { messages, .. } => Some(
                messages
                    .into_iter()
                    .map(|m| {
                        assert_eq!(m.item.epoch, epoch, "kept with its epoch");
                        let said = m.item.data.strip_prefix(KEPT).expect("the history item");
                        (m.seq, said.to_vec())
                    })
                    .collect(),
            ),
            _ => None,
        })
        .await
    }

    /// Leaves a note, padded as every inbox note is, and gives what the
    /// server says of it.
    async fn deliver(&mut self, to: &str, data: &[u8]) -> RoomEvent {
        let mut data = data.to_vec();
        data.resize(hermod_proto::MAX_NOTE, 0);
        self.ask(RoomRequest::Deliver {
            to: to.into(),
            data,
        })
        .await;
        self.event().await
    }
}

/// What marks a history item [`Person::say`] sent, apart from its live
/// MLS message.
const KEPT: &[u8] = b"kept: ";

fn at(name: &str, domain: &str) -> String {
    format!("{name}@{domain}")
}

/// A channel's address: `#Name@domain`.
fn channel_at(name: &str, domain: &str) -> String {
    hermod_proto::channel_address(name, domain)
}

#[tokio::test]
async fn people_look_each_other_up_across_servers() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (_kim, kim_keys) = Person::with_keys(net, "Kim").await;
    let (mut sam, sam_keys) = Person::with_keys(org, "Sam").await;

    // Sam's server asks Kim's. The answer names Kim with her server, as
    // she spells herself.
    sam.ask(RoomRequest::Directory {
        name: at("kim", NET),
        fresh: false,
        log_size: None,
    })
    .await;
    match sam.event().await {
        RoomEvent::DirectoryEntry {
            name,
            identity,
            problem,
            ..
        } => {
            assert_eq!(name, at("Kim", NET));
            assert_eq!(identity, Some(kim_keys.identity_info()));
            assert_eq!(problem, None);
        }
        other => panic!("{other:?}"),
    }
    // Nobody by that name there: no account, and no problem either.
    sam.ask(RoomRequest::Directory {
        name: at("Nobody", NET),
        fresh: false,
        log_size: None,
    })
    .await;
    assert!(matches!(
        sam.event().await,
        RoomEvent::DirectoryEntry { name, identity: None, problem: None, .. } if name == at("Nobody", NET)
    ));
    // A server that does not answer, and a name that is no server's.
    for domain in [COM, "not a domain"] {
        sam.ask(RoomRequest::Directory {
            name: at("Kim", domain),
            fresh: false,
            log_size: None,
        })
        .await;
        assert!(
            matches!(
                sam.event().await,
                RoomEvent::DirectoryEntry {
                    identity: None,
                    problem: Some(LookupProblem::Unreachable),
                    ..
                }
            ),
            "{domain}"
        );
    }
    // Sam's own server, named in full, is still just Sam's server.
    sam.ask(RoomRequest::Directory {
        name: at("sam", ORG),
        fresh: false,
        log_size: None,
    })
    .await;
    assert!(matches!(
        sam.event().await,
        RoomEvent::DirectoryEntry { name, identity: Some(identity), problem: None, .. }
            if name == "Sam" && identity == sam_keys.identity_info()
    ));

    // Public channels are found the same way.
    net.db
        .create_channel(
            "Book Club",
            NET,
            &public::staff("Book Club", NET, hermod_proto::Reach::Federated),
            public::operator(&net.db).await,
            hermod_proto::Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();
    sam.ask(RoomRequest::ChannelFind {
        reach: None,
        name: channel_at("book club", NET),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::Channel {
            local: false,
            query: channel_at("book club", NET),
            name: Some(channel_at("Book Club", NET)),
            created: false,
            invite_only: false,
            problem: None,
        }
    );
    // Without its sign that is a person's address, and the answer says
    // what to type. A person's address is no channel either.
    sam.ask(RoomRequest::ChannelFind {
        reach: None,
        name: at("book club", NET),
    })
    .await;
    assert_eq!(
        refused(&mut sam).await,
        format!(
            "A channel's address starts with #. If you mean the channel, type #book club@{NET}."
        )
    );
    sam.ask(RoomRequest::ChannelFind {
        reach: None,
        name: format!("@kim@{NET}"),
    })
    .await;
    assert_eq!(
        refused(&mut sam).await,
        format!(
            "@kim@{NET} is not a channel. A channel's address looks like #General@example.org."
        )
    );
    // A channel is no person, and a person may have @ in front.
    sam.ask(RoomRequest::Directory {
        name: channel_at("Book Club", NET),
        fresh: false,
        log_size: None,
    })
    .await;
    assert_eq!(
        refused(&mut sam).await,
        format!(
            "#Book Club@{NET} is a channel, not a person. A person's address looks like kim@example.org."
        )
    );
    sam.ask(RoomRequest::Directory {
        name: format!("@kim@{NET}"),
        fresh: false,
        log_size: None,
    })
    .await;
    assert!(matches!(
        sam.event().await,
        RoomEvent::DirectoryEntry { name, identity: Some(_), problem: None, .. }
            if name == at("Kim", NET)
    ));
    sam.ask(RoomRequest::ChannelFind {
        reach: None,
        name: channel_at("Nothing", COM),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::Channel {
            local: false,
            query: channel_at("Nothing", COM),
            name: None,
            created: false,
            invite_only: false,
            problem: Some(LookupProblem::Unreachable),
        }
    );
    assert_eq!(org.domain, ORG);
}

#[tokio::test]
async fn notes_cross_servers_and_blocked_people_are_not_told() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let mut kim = Person::login(net, "Kim", "kim-device").await;
    let mut sam = Person::login(org, "Sam", "sam-device").await;
    let mut ana = Person::login(org, "Ana", "ana-device").await;
    let kim_at = at("Kim", NET);

    // A sealed note from Sam reaches Kim's devices, and waits for those
    // that are away.
    assert_eq!(
        sam.deliver(&kim_at, b"sealed invitation").await,
        RoomEvent::Delivered { to: kim_at.clone() }
    );
    assert_eq!(kim.notes().await, [b"sealed invitation".to_vec()]);
    let mut phone = Person::login(net, "Kim", "kim-phone").await;
    assert_eq!(phone.notes().await, [b"sealed invitation".to_vec()]);

    // To nobody, and to a server that does not answer.
    match sam.deliver(&at("Nobody", NET), b"x").await {
        RoomEvent::Error { message, .. } => {
            assert_eq!(message, format!("Could not send that to Nobody@{NET}."));
        }
        other => panic!("{other:?}"),
    }
    match sam.deliver(&at("Kim", COM), b"x").await {
        RoomEvent::Error { message, .. } => {
            assert_eq!(message, format!("Could not reach {COM}. Try again later."));
        }
        other => panic!("{other:?}"),
    }

    // Kim blocks Sam: every device of hers hears of it, Sam is told his
    // note was left, and it is dropped. Ana's still arrives.
    let sam_key = hermod_proto::address_key("Sam", ORG);
    let lists = kim.block(BlockTarget::Person(at("SAM", ORG)), true).await;
    assert_eq!(lists, (vec![sam_key.clone()], vec![]));
    phone
        .wait(|m| matches!(m, ServerMessage::Blocked { .. }).then_some(()))
        .await;
    assert_eq!(
        sam.deliver(&kim_at, b"from sam").await,
        RoomEvent::Delivered { to: kim_at.clone() }
    );
    kim.no_note().await;
    assert_eq!(
        ana.deliver(&kim_at, b"from ana").await,
        RoomEvent::Delivered { to: kim_at.clone() }
    );
    assert_eq!(kim.notes().await, [b"from ana".to_vec()]);

    // Everyone on that server: Ana's notes go the same way. Taking Sam
    // off the list changes nothing while his server is on it.
    let lists = kim
        .block(BlockTarget::Domain(ORG.to_uppercase()), true)
        .await;
    assert_eq!(lists, (vec![sam_key.clone()], vec![ORG.to_string()]));
    let lists = kim.block(BlockTarget::Person(at("Sam", ORG)), false).await;
    assert_eq!(lists, (vec![], vec![ORG.to_string()]));
    for person in [&mut sam, &mut ana] {
        assert_eq!(
            person.deliver(&kim_at, b"dropped").await,
            RoomEvent::Delivered { to: kim_at.clone() }
        );
    }
    kim.no_note().await;

    // A device that logs in later is told whom the account blocks.
    let mut tablet = Person::login(net, "Kim", "kim-tablet").await;
    let told = tablet
        .wait(|m| match m {
            ServerMessage::Blocked { people, domains } => Some((people, domains)),
            _ => None,
        })
        .await;
    assert_eq!(told, (vec![], vec![ORG.to_string()]));

    // Unblocked, notes arrive again.
    let lists = kim.block(BlockTarget::Domain(ORG.into()), false).await;
    assert_eq!(lists, (vec![], vec![]));
    assert_eq!(
        sam.deliver(&kim_at, b"again").await,
        RoomEvent::Delivered { to: kim_at.clone() }
    );
    assert_eq!(kim.notes().await, [b"again".to_vec()]);

    // Not oneself, not one's own server, and not something that is no
    // address.
    for (who, says) in [
        (BlockTarget::Person("kim".into()), "block yourself"),
        (BlockTarget::Person(at("Kim", NET)), "block yourself"),
        (BlockTarget::Domain(NET.into()), "your own server"),
        (BlockTarget::Domain("not a domain".into()), "not a server"),
        (BlockTarget::Person("@".into()), "not an address"),
        (BlockTarget::Person(at("a@b", ORG)), "not an address"),
    ] {
        kim.send(ClientMessage::Block { who, blocked: true }).await;
        let error = kim.error().await;
        assert!(error.contains(says), "{error}");
    }

    // Blocks hold on one's own server too: a bare name is someone there.
    let mut near = Person::login(net, "Ana", "ana-device").await;
    let lists = kim.block(BlockTarget::Person("Ana".into()), true).await;
    assert_eq!(lists.0, [hermod_proto::address_key("Ana", NET)]);
    assert_eq!(
        near.deliver("Kim", b"from next door").await,
        RoomEvent::Delivered { to: "Kim".into() }
    );
    kim.no_note().await;
}

#[tokio::test]
async fn an_account_the_operator_cut_off_is_cut_off_both_ways() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let mut kim = Person::login(net, "Kim", "kim-device").await;
    let mut ana = Person::login(net, "Ana", "ana-device").await;
    let mut sam = Person::login(org, "Sam", "sam-device").await;
    let (kim_at, ana_at, sam_at) = (at("Kim", NET), at("Ana", NET), at("Sam", ORG));
    let delivered = |to: &str| RoomEvent::Delivered { to: to.into() };
    assert_eq!(sam.deliver(&kim_at, b"before").await, delivered(&kim_at));
    assert_eq!(kim.notes().await, [b"before".to_vec()]);

    // The first server's operator cuts Kim off, however her address is
    // spelled.
    let kim_key = hermod_proto::address_key("kim", NET);
    assert!(
        org.db
            .set_federation_account_blocked(&kim_key, true)
            .await
            .unwrap()
    );
    // From then on nothing goes to her from this server: its people are
    // told so, since it is their own server's doing. Her server never
    // hears of it. The server reads its lists within a moment.
    let mut refused = None;
    for _ in 0..100 {
        match sam.deliver(&kim_at, b"meanwhile").await {
            RoomEvent::Error { message, .. } => {
                refused = Some(message);
                break;
            }
            RoomEvent::Delivered { .. } => {
                kim.notes().await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        refused,
        Some(format!("Your server does not talk to {kim_at}."))
    );
    let shouted = kim_at.to_uppercase();
    match sam.deliver(&shouted, b"to kim").await {
        RoomEvent::Error { message, .. } => {
            assert_eq!(message, format!("Your server does not talk to {shouted}."));
        }
        other => panic!("{other:?}"),
    }
    kim.no_note().await;
    // Her notes are answered as left, and dropped.
    assert_eq!(kim.deliver(&sam_at, b"from kim").await, delivered(&sam_at));
    sam.no_note().await;
    // Everyone else on her server is reached as before, and reaches
    // this one.
    assert_eq!(sam.deliver(&ana_at, b"to ana").await, delivered(&ana_at));
    assert_eq!(ana.notes().await, [b"to ana".to_vec()]);
    assert_eq!(ana.deliver(&sam_at, b"from ana").await, delivered(&sam_at));
    assert_eq!(sam.notes().await, [b"from ana".to_vec()]);

    // Let back, notes go both ways again.
    assert!(
        org.db
            .set_federation_account_blocked(&kim_key, false)
            .await
            .unwrap()
    );
    let mut reached = false;
    for _ in 0..100 {
        if sam.deliver(&kim_at, b"again").await == delivered(&kim_at) {
            reached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(reached, "notes reach her again");
    assert_eq!(kim.notes().await, [b"again".to_vec()]);
    assert_eq!(kim.deliver(&sam_at, b"hello").await, delivered(&sam_at));
    assert_eq!(sam.notes().await, [b"hello".to_vec()]);
}

#[tokio::test]
async fn servers_that_do_not_federate_say_so() {
    // example.org blocks example.net; a third server has federation off.
    let all = servers(
        &[ORG, NET, "quiet.hermod.test"],
        |domain, section| match domain {
            ORG => section.block = vec![NET.into()],
            "quiet.hermod.test" => section.enabled = false,
            _ => {}
        },
    )
    .await;
    let (org, net, quiet) = (&all[0], &all[1], &all[2]);
    let mut sam = Person::login(org, "Sam", "sam-device").await;
    let mut kim = Person::login(net, "Kim", "kim-device").await;
    let mut ana = Person::login(quiet, "Ana", "ana-device").await;

    let looks_up = async |person: &mut Person, address: String| {
        person
            .ask(RoomRequest::Directory {
                name: address,
                fresh: false,
                log_size: None,
            })
            .await;
        match person.event().await {
            RoomEvent::DirectoryEntry {
                identity: None,
                problem,
                ..
            } => problem,
            other => panic!("{other:?}"),
        }
    };
    // Sam's own server does not talk to Kim's.
    assert_eq!(
        looks_up(&mut sam, at("Kim", NET)).await,
        Some(LookupProblem::NotFederating)
    );
    // Kim's does, and is refused.
    assert_eq!(
        looks_up(&mut kim, at("Sam", ORG)).await,
        Some(LookupProblem::Refused)
    );
    // A server with federation off talks to none, and none to it.
    assert_eq!(
        looks_up(&mut ana, at("Kim", NET)).await,
        Some(LookupProblem::NotFederating)
    );
    assert_eq!(
        looks_up(&mut kim, at("Ana", "quiet.hermod.test")).await,
        Some(LookupProblem::Refused)
    );

    // Notes say the same, in words.
    for (person, to, says) in [
        (
            &mut sam,
            at("Kim", NET),
            format!("Your server does not talk to {NET}."),
        ),
        (
            &mut kim,
            at("Sam", ORG),
            format!("{ORG} does not talk to your server."),
        ),
        (
            &mut ana,
            at("Kim", NET),
            format!("Your server does not talk to {NET}."),
        ),
    ] {
        match person.deliver(&to, b"sealed").await {
            RoomEvent::Error { message, .. } => assert_eq!(message, says),
            other => panic!("{other:?}"),
        }
    }
}

fn founder(owner: &Person, room: &str) -> hermod_proto::moderation::SignedRoster {
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let identity = owner.secret.as_ref().unwrap();
    identity.sign_roster(&NextRoster::first(room).roster(vec![Admin {
        address: owner.address.clone(),
        key: identity.identity_key(),
        level: Level::Owner,
    }]))
}

async fn shared(server: &Server, name: &str, owner: &Person) -> RoomKey {
    let reach = hermod_proto::Reach::Federated;
    let domain = server.domain;
    let id = public::operator(&server.db).await;
    let key = RoomKey::for_channel(name, domain, reach);
    let room = key.id();
    let state =
        hermod_proto::moderation::ChannelState::start(&room, founder(owner, &room)).unwrap();
    server
        .db
        .create_channel(name, domain, &state, id, reach)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    key
}

/// A message sealed in an epoch the room's group has left is turned
/// away, with a refusal for its room that its device knows, and nobody
/// gets it: whoever the change took out still holds that epoch's keys.
/// Sealed again in the group's epoch, it goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_sealed_in_an_epoch_the_group_left_is_turned_away() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let key = RoomKey::random();
    let room = key.id();
    let (_, _, group) = groups::pair(&mut kim, &mut sam, &key).await;

    let write = |epoch: u64, text: &[u8]| RoomRequest::Message {
        room: room.clone(),
        item: hermod_proto::HistoryItem {
            epoch,
            data: text.to_vec(),
        },
        data: text.to_vec(),
        owner: None,
    };
    sam.ask(write(group.position.epoch - 1, b"old")).await;
    let refused = loop {
        if let RoomEvent::Error {
            room,
            request,
            message,
        } = sam.event().await
        {
            break (room, request, message);
        }
    };
    assert_eq!(
        refused,
        (
            Some(room.clone()),
            Some("message".to_string()),
            hermod_proto::MESSAGE_EPOCH_LEFT.to_string()
        )
    );
    sam.ask(write(group.position.epoch, b"new")).await;
    let got = kim
        .find(|e| match e {
            RoomEvent::Message { data, .. } => Some(data),
            _ => None,
        })
        .await;
    assert_eq!(got, b"new");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_people_on_two_servers_share_a_room() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let key = RoomKey::random();
    let room = key.id();
    let (kim_sub, sam_sub, _) = groups::pair(&mut kim, &mut sam, &key).await;

    // Sealed notes go both ways.
    kim.ask(RoomRequest::Post {
        room: room.clone(),
        to: None,
        data: b"status".to_vec(),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::Posted {
            room: room.clone(),
            from: kim_sub,
            data: b"status".to_vec()
        }
    );
    sam.ask(RoomRequest::Nudge {
        room: room.clone(),
        data: b"nudge".to_vec(),
        admin: None,
    })
    .await;
    assert_eq!(
        kim.event().await,
        RoomEvent::Nudged {
            room: room.clone(),
            from: sam_sub,
            data: b"nudge".to_vec()
        }
    );

    // Messages are kept on both servers, each under its own numbers.
    kim.say(&key, 2, b"from kim", b"kim token").await;
    assert_eq!(kim.hears().await, (1, b"from kim".to_vec()));
    assert_eq!(sam.hears().await, (1, b"from kim".to_vec()));
    sam.say(&key, 2, b"from sam", b"sam token").await;
    assert_eq!(kim.hears().await, (2, b"from sam".to_vec()));
    assert_eq!(sam.hears().await, (2, b"from sam".to_vec()));
    let both_messages = vec![(1, b"from kim".to_vec()), (2, b"from sam".to_vec())];
    assert_eq!(sam.history(&key, 2).await, both_messages);
    assert_eq!(kim.history(&key, 2).await, both_messages);
    // Sam's are kept by his own server, under the room's name there.
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 2);

    // Only its sender deletes a message, and it goes from both servers.
    sam.ask(RoomRequest::Remove {
        room: room.clone(),
        seq: 1,
        admin: None,
        token: Some(b"sam token".to_vec()),
    })
    .await;
    assert!(matches!(sam.event().await, RoomEvent::Error { .. }));
    sam.ask(RoomRequest::Remove {
        room: room.clone(),
        seq: 2,
        admin: None,
        token: Some(b"sam token".to_vec()),
    })
    .await;
    let removed = RoomEvent::Removed {
        room: room.clone(),
        seq: 2,
    };
    assert_eq!(kim.event().await, removed);
    assert_eq!(sam.event().await, removed);
    assert_eq!(sam.history(&key, 2).await, vec![(1, b"from kim".to_vec())]);

    // The history setting is shared: the lower of their choices, on
    // both servers.
    let short = hermod_proto::Retention {
        text_days: 1,
        text_count: 5,
        voice_hours: 1,
        voice_count: 5,
    };
    sam.ask(RoomRequest::SetRetention {
        room: room.clone(),
        retention: short,
    })
    .await;
    let changed = RoomEvent::RetentionChanged {
        room: room.clone(),
        retention: short,
    };
    assert_eq!(kim.event().await, changed);
    assert_eq!(sam.event().await, changed);

    // Invisible, Sam is gone for Kim; visible again, back.
    sam.ask(RoomRequest::Visibility { hidden: true }).await;
    assert_eq!(
        kim.event().await,
        RoomEvent::Left {
            room: room.clone(),
            sub: sam_sub
        }
    );
    sam.ask(RoomRequest::Visibility { hidden: false }).await;
    assert_eq!(
        kim.event().await,
        RoomEvent::Joined {
            room: room.clone(),
            sub: sam_sub
        }
    );

    // When Sam's connection closes, Kim hears he left.
    let offline = sam.unplug();
    assert_eq!(
        kim.event().await,
        RoomEvent::Left {
            room: room.clone(),
            sub: sam_sub
        }
    );

    // Closing the conversation closes it on both servers.
    let mut sam = Person::resume(net, "Sam", offline).await;
    sam.rebind(&key).await;
    let (_, _, last) = sam.open_bare(&key, Some(ORG)).await;
    assert_eq!(last, 2);
    kim.find(|e| matches!(e, RoomEvent::Joined { .. }).then_some(()))
        .await;
    kim.ask(RoomRequest::Close { room: room.clone() }).await;
    let closed = RoomEvent::Closed { room: room.clone() };
    assert_eq!(kim.event().await, closed);
    assert_eq!(sam.event().await, closed);
    for _ in 0..100 {
        if net.db.hub_items(&room, ORG).await.unwrap() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(net.db.hub_items(&room, ORG).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_room_keeps_waits_for_a_server_with_nobody_connected() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let key = RoomKey::random();
    let (mut sam, _) = Person::member(net, "Sam").await;
    groups::pair(&mut kim, &mut sam, &key).await;

    let offline = sam.unplug();
    kim.find(|e| matches!(e, RoomEvent::Left { .. }).then_some(()))
        .await;

    // With no link, what Kim sends still reaches Sam's server.
    kim.say(&key, 2, b"one", b"t1").await;
    kim.say(&key, 2, b"two", b"t2").await;
    kim.say(&key, 2, b"three", b"t3").await;
    for _ in 0..3 {
        kim.hears().await;
    }
    kim.ask(RoomRequest::Remove {
        room: key.id(),
        seq: 2,
        admin: None,
        token: Some(b"t2".to_vec()),
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Removed { .. }).then_some(()))
        .await;
    // Delivered, and so no longer held by the hub. Sam's server has
    // the two messages that are left before the hub lets go of the
    // last of them: nothing waiting is not enough to wait for, as it
    // is also so before the hub has put anything in line.
    let room = key.id();
    settles("what Kim sent did not reach the other server", || async {
        net.db.hub_items(&room, ORG).await.unwrap() == 2
            && org.db.deliveries_waiting(NET).await.unwrap().0 == 0
    })
    .await;

    // Sam comes back and finds them, under his server's numbers.
    let mut sam = Person::resume(net, "Sam", offline).await;
    sam.rebind(&key).await;
    let (_, _, last) = sam.open_bare(&key, Some(ORG)).await;
    assert_eq!(last, 3);
    assert_eq!(
        sam.history(&key, 2).await,
        vec![(1, b"one".to_vec()), (3, b"three".to_vec())]
    );
}

#[tokio::test]
async fn a_device_is_told_when_the_hub_cannot_be_asked() {
    // The first server does not talk to the third; the second one talks
    // to both. Nothing listens where the third is said to be.
    let both = servers(&[ORG, NET], |domain, federation| {
        if domain == ORG {
            federation.block = vec![COM.into()];
        }
    })
    .await;
    let (org, net) = (&both[0], &both[1]);
    let key = RoomKey::random();
    let unreachable = |hub: &str, problem| RoomEvent::Unreachable {
        room: key.id(),
        hub: hub.into(),
        problem,
    };

    let mut kim = Person::login(org, "Kim", "kim-device").await;
    kim.ask_open(&key, Some(COM)).await;
    assert_eq!(
        kim.event().await,
        unreachable(COM, LookupProblem::NotFederating)
    );

    let mut sam = Person::login(net, "Sam", "sam-device").await;
    sam.ask_open(&key, Some(COM)).await;
    assert_eq!(
        sam.event().await,
        unreachable(COM, LookupProblem::Unreachable)
    );

    // A proof made for another hub, another account or another time
    // opens nothing, and is not passed on.
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let open = |hub: &str, proof: Vec<u8>, at: u64| RoomRequest::Open {
        room: key.id(),
        hub: Some(hub.into()),
        at: Some(at),
        auth_key: key.auth_key(),
        proof,
        watch: None,
        accept: None,
        keep: None,
    };
    let challenge = sam.challenge.clone();
    let address = sam.address.clone();
    for request in [
        open(ORG, key.prove_remote(&challenge, COM, &address, at), at),
        open(ORG, key.prove_remote(&challenge, ORG, &kim.address, at), at),
        open(
            ORG,
            key.prove_remote(&challenge, ORG, &address, at - 600),
            at - 600,
        ),
        open(ORG, key.prove(&challenge), at),
    ] {
        sam.ask(request).await;
        match sam.event().await {
            RoomEvent::Error { message, .. } => {
                assert_eq!(message, "You do not have access to that conversation.")
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_is_told_when_the_hub_goes_and_comes_back() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let key = RoomKey::random();
    let room = key.id();
    groups::pair(&mut kim, &mut sam, &key).await;

    // Sam's server stops talking to Kim's: the link closes, Sam is told
    // the room is not open any more, and Kim that he left.
    net.db.set_federation_policy(ORG, true).await.unwrap();
    let told = sam
        .find(|e| match e {
            RoomEvent::Unreachable { room, hub, .. } => Some((room, hub)),
            _ => None,
        })
        .await;
    assert_eq!(told, (room.clone(), ORG.to_string()));
    kim.find(|e| matches!(e, RoomEvent::Left { .. }).then_some(()))
        .await;
    // Nothing can be sent there meanwhile.
    sam.say(&key, 2, b"lost", b"t").await;
    assert!(matches!(sam.event().await, RoomEvent::Error { .. }));
    // What Kim says meanwhile is refused by Sam's server, and held.
    kim.say(&key, 2, b"while away", b"t").await;
    kim.hears().await;

    // It talks to Kim's again: Sam is told, opens the room again with a
    // new proof, and finds what was held.
    net.db.clear_federation_policy(ORG, true).await.unwrap();
    sam.find(|e| matches!(e, RoomEvent::Reachable { .. }).then_some(()))
        .await;
    sam.rebind(&key).await;
    sam.open_bare(&key, Some(ORG)).await;
    kim.find(|e| matches!(e, RoomEvent::Joined { .. }).then_some(()))
        .await;
    for _ in 0..100 {
        if !sam.history(&key, 2).await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        sam.history(&key, 2).await,
        vec![(1, b"while away".to_vec())]
    );
    sam.quiet().await;
}

// --- voice ------------------------------------------------------------------

/// Three servers, a room on the first that Kim there started, and in it
/// Sam on the second with two devices and Ana on the third. Gives the
/// people and their numbers in the room: Kim, Sam, Sam's tablet, Ana.
async fn three_in_a_room(all: &[Server]) -> (RoomKey, [Person; 4], [u32; 4]) {
    let (mut kim, _) = Person::member(&all[0], "Kim").await;
    let den = shared(&all[0], "Den", &kim).await;
    let key = &den;
    let [mut sam, mut tablet] = Person::phones(&all[1], "Sam").await;
    let (mut ana, _) = Person::member(&all[2], "Ana").await;
    let (kim_sub, _, _) = kim.open_bare(key, None).await;
    let mut group = kim.start(key).await;
    let (sam_sub, _, _) = sam.open_bare(key, Some(ORG)).await;
    group.admit(&mut sam, key).await;
    let (tablet_sub, _, _) = tablet.open_bare(key, Some(ORG)).await;
    group.admit(&mut tablet, key).await;
    let (ana_sub, others, _) = ana.open_bare(key, Some(ORG)).await;
    group.admit(&mut ana, key).await;
    assert_eq!(others.len(), 3);

    // Everyone has heard of everyone before anyone talks.
    for person in [&mut kim, &mut sam, &mut tablet, &mut ana] {
        while person.pull(Duration::from_millis(200)).await {}
        person.room.clear();
    }
    (
        den,
        [kim, sam, tablet, ana],
        [kim_sub, sam_sub, tablet_sub, ana_sub],
    )
}

/// A room's server sets how much a talk there may send, and it holds
/// what it passes on to that. A talker's own server gives its other
/// devices in the room the sound straight away, without waiting for
/// the room's server, so it holds its own people to the same limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_holds_its_own_people_to_what_a_rooms_server_allows() {
    use hermod_proto::moderation::{PacketLength, VoiceQuality};
    use hermod_proto::{AdminRequest, SettingsChange};
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    let (key, [mut kim, mut sam, mut tablet, mut ana], _) = three_in_a_room(&all).await;

    // The Owner of the room's server allows very low quality and no
    // more. Every device in the room is told, on each server.
    all[0].db.set_owner("Kim", true).await.unwrap();
    kim.send(ClientMessage::Admin(AdminRequest::SetSettings {
        change: SettingsChange {
            voice_quality: Some(VoiceQuality::VeryLow),
            ..Default::default()
        },
    }))
    .await;
    for person in [&mut kim, &mut sam, &mut tablet, &mut ana] {
        let limits = person
            .find(|e| match e {
                RoomEvent::Limits {
                    quality, packet_ms, ..
                } => Some((quality, packet_ms)),
                _ => None,
            })
            .await;
        assert_eq!(limits, (VoiceQuality::VeryLow, PacketLength::Ms10));
    }

    // Sam, on the second server, sends two seconds of high quality at
    // once: 100 packets of 165 bytes. Very low may send 33 of them:
    // its own packets are 60 ms long.
    let most = 2000 / VoiceQuality::VeryLow.packet_ms(Default::default()) as usize;
    assert_eq!(most, 33);
    let sound = async |person: &mut Person| {
        for seq in 0..100 {
            let frame = AudioUp {
                seq,
                payload: vec![7; 165],
            };
            person
                .ws
                .send(Message::Binary(frame.encode().into()))
                .await
                .unwrap();
        }
    };
    let heard = async |person: &mut Person| {
        while person.pull(Duration::from_millis(400)).await {}
        person.room.clear();
        person.audio.drain(..).count()
    };
    sam.talk_at(&key, b"sam's note", b"sam's token", VoiceQuality::VeryLow)
        .await;
    sound(&mut sam).await;
    let mut at_kim = heard(&mut kim).await;
    assert!((most..=most + 4).contains(&at_kim), "{at_kim}");
    // He lets go and talks again at once, and then from his other
    // device: the limit is his account's, not the talk's, so the three
    // talks together get little more through than one may. (What a
    // second lets through besides is 21 packets.)
    sam.ask(RoomRequest::TalkEnd).await;
    sam.talk_at(&key, b"sam's note", b"sam's token", VoiceQuality::VeryLow)
        .await;
    sound(&mut sam).await;
    sam.ask(RoomRequest::TalkEnd).await;
    // The room's server has let both talks end before the next asks.
    kim.ended().await;
    kim.ended().await;
    tablet
        .talk_at(&key, b"sam's note", b"sam's token", VoiceQuality::VeryLow)
        .await;
    sound(&mut tablet).await;
    // The people of the other servers hear what the room's server
    // passed on. His other device hears his first two talks straight
    // from his own server, which holds them to the same.
    at_kim += heard(&mut kim).await;
    assert!((most..=most + 40).contains(&at_kim), "{at_kim}");
    for person in [&mut ana, &mut tablet] {
        let heard = heard(person).await;
        assert!((most..=most + 40).contains(&heard), "{heard}");
    }
    let heard = heard(&mut sam).await;
    assert!(heard <= 40, "{heard}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_departure_matches_the_occupied_device_after_reconnect() {
    let servers = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&servers[0], &servers[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let key = RoomKey::random();
    let (_, _, mut group) = groups::pair(&mut kim, &mut sam, &key).await;
    let offline = sam.unplug();
    let mut sam = Person::resume(net, "Sam", offline).await;
    group.depart(&mut sam).await;
    group
        .carry_account_change(&mut kim, &key, &sam.address, |place, cause| {
            cause.covers_departure(place)
        })
        .await;
    assert_eq!(
        org.db.room_epoch(&key.id()).await.unwrap(),
        Some(group.position.epoch)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_closure_ends_the_contact_and_targets_only_the_public_place() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let contact = RoomKey::random();
    groups::pair(&mut kim, &mut sam, &contact).await;
    let channel = shared(org, "Garden", &kim).await;
    kim.open_bare(&channel, None).await;
    let mut group = kim.start(&channel).await;
    sam.open_bare(&channel, Some(ORG)).await;
    group.witness(&mut kim, &mut sam, &channel).await;
    // Preparation alone does not subscribe Kim to channel changes.
    // Confirm her place and verify Sam before closing the account.
    group.review(&mut kim, &sam, &channel).await;
    let origin = sam.origin.clone().unwrap();
    let address = sam.address.clone();
    drop(sam);
    let id = net.db.find_user("Sam").await.unwrap().unwrap().id;
    net.db.begin_settlement(id, NET).await.unwrap();
    net.db.erase_settled(id, &net.config).await.unwrap();
    settles("the remote pair stayed open", || async {
        org.db.room_epoch(&contact.id()).await.unwrap().is_none()
    })
    .await;
    group
        .carry_account_change(&mut kim, &channel, &address, |place, source| {
            source.covers_closure(place, &origin.origin(NET), hermod_server::history::now())
        })
        .await;
    assert_eq!(
        org.db.room_epoch(&channel.id()).await.unwrap(),
        Some(group.position.epoch)
    );
}

/// A home sends a new signed list. A reversible disable never supplies
/// a closure, even on a fresh remote directory lookup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accounts_server_tells_the_rooms_it_is_in_elsewhere() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    net.db
        .set_role("Ana", Some(hermod_proto::ServerRole::Admin))
        .await
        .unwrap();
    let (mut kim, _) = Person::member(org, "Kim").await;
    let (mut sam, secret) = Person::member(net, "Sam").await;
    let key = RoomKey::random();
    let (_, _, mut group) = groups::pair(&mut kim, &mut sam, &key).await;

    let list = secret.sign_device_list(
        &sam.address,
        2,
        vec![hermod_proto::keys::DeviceEntry {
            device: "sam-device".into(),
            key: vec![7; 32],
        }],
    );
    sam.send(ClientMessage::SetDeviceList { list: list.clone() })
        .await;
    group
        .carry_delisting(&mut kim, &key, &sam.address, &list)
        .await;

    let mut ana = Person::login(net, "Ana", "ana-device").await;
    ana.send(ClientMessage::Admin(hermod_proto::AdminRequest::Disable {
        name: "Sam".into(),
    }))
    .await;
    ana.wait(|m| match m {
        ServerMessage::AdminState { accounts, .. }
            if accounts.iter().any(|a| a.name == "Sam" && a.disabled) =>
        {
            Some(())
        }
        _ => None,
    })
    .await;
    assert!(net.db.find_user("Sam").await.unwrap().unwrap().disabled);
    let before = org.db.dues(&key.id()).await.unwrap();
    kim.ask(RoomRequest::Directory {
        name: sam.address.clone(),
        fresh: true,
        log_size: None,
    })
    .await;
    kim.find(|e| match e {
        RoomEvent::DirectoryEntry {
            identity, problem, ..
        } => {
            assert!(identity.is_none() && problem.is_none());
            Some(())
        }
        RoomEvent::Due { .. } => panic!("unexpected carrier request after disable"),
        _ => None,
    })
    .await;
    assert_eq!(org.db.dues(&key.id()).await.unwrap(), before);
}

/// An account signs a new device list while its server has no link up
/// to a server that hosts a room it is in: the room's server gets it once
/// a link is up again, instead of never.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_list_signed_while_no_link_is_up_reaches_the_rooms_server_later() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let [mut sam, mut tablet] = Person::phones(net, "Sam").await;
    let key = RoomKey::random();
    let (_, _, mut group) = groups::pair(&mut kim, &mut sam, &key).await;

    // Wait for a confirmed break. Delist the phone and keep the tablet.
    net.db.set_federation_policy(ORG, true).await.unwrap();
    sam.find(|e| matches!(e,RoomEvent::Unreachable{hub,..} if hub==ORG).then_some(()))
        .await;
    let list = tablet.only_device(2);
    tablet
        .send(ClientMessage::SetDeviceList { list: list.clone() })
        .await;
    tablet
        .wait(|m| matches!(m, ServerMessage::Devices { .. }).then_some(()))
        .await;
    let address = sam.address.clone();
    drop(sam);
    drop(tablet);
    net.db.clear_federation_policy(ORG, true).await.unwrap();
    group.carry_delisting(&mut kim, &key, &address, &list).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn people_on_three_servers_talk_in_one_room() {
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    let (key, [mut kim, mut sam, mut tablet, mut ana], [kim_sub, sam_sub, _, ana_sub]) =
        three_in_a_room(&all).await;
    let room = key.id();

    // Sam, on the second server, talks. The hub gives him the floor;
    // everyone else hears that he started, each under a stream number
    // of their own server.
    let sam_stream = sam.talk(&key, b"sam's note", b"sam's token").await;
    let (kim_stream, from) = kim.started().await;
    assert_eq!(from, sam_sub);
    let (ana_stream, from) = ana.started().await;
    assert_eq!(from, sam_sub);
    // His own server knows the turn by one number, for him and for his
    // other device.
    assert_eq!(tablet.started().await, (sam_stream, sam_sub));

    // His audio reaches the hub's people, the third server's, and his
    // own other device; never himself.
    sam.frames(0..5, 1).await;
    kim.hears_frames(kim_stream, 0..5, 1).await;
    ana.hears_frames(ana_stream, 0..5, 1).await;
    tablet.hears_frames(sam_stream, 0..5, 1).await;

    // While he has the floor, nobody else gets it, wherever they are,
    // and what they send anyway goes nowhere.
    ana.ask(RoomRequest::TalkStart {
        room: room.clone(),
        note: b"ana's note".to_vec(),
        quality: hermod_proto::moderation::VoiceQuality::High,
        admin: None,
        owner: None,
    })
    .await;
    assert_eq!(
        ana.event().await,
        RoomEvent::Busy {
            room: room.clone(),
            note: b"sam's note".to_vec()
        }
    );
    ana.frames(0..3, 9).await;
    kim.frames(0..3, 9).await;

    // Long enough to be kept, then he lets go.
    tokio::time::sleep(Duration::from_millis(600)).await;
    sam.ask(RoomRequest::TalkEnd).await;
    assert_eq!(kim.ended().await, (kim_stream, None));
    assert_eq!(ana.ended().await, (ana_stream, None));
    assert_eq!(tablet.ended().await, (sam_stream, None));

    // The hub stored the voice message, and so did each of the other
    // servers, for its own people, under its own number.
    let at_hub = kim.stored().await;
    assert!(at_hub.millis >= 500);
    assert_eq!(at_hub.note, b"sam's note");
    let at_sam = sam.stored().await;
    assert_eq!(tablet.stored().await, at_sam);
    let at_ana = ana.stored().await;
    for copy in [&at_sam, &at_ana] {
        assert_eq!(
            (copy.millis, copy.epoch, &copy.note),
            (at_hub.millis, at_hub.epoch, &at_hub.note)
        );
    }
    // Nobody heard the stray frames.
    for person in [&mut kim, &mut sam, &mut tablet, &mut ana] {
        person.quiet().await;
    }

    // Ana plays it from her own server; so does someone there who was
    // not listening.
    ana.ask(RoomRequest::FetchTurn {
        room: room.clone(),
        seq: at_ana.seq,
    })
    .await;
    match ana.event().await {
        RoomEvent::Turn { note, frames, .. } => {
            assert_eq!(note, b"sam's note");
            assert_eq!(frames, vec![vec![1u8; 20]; 5]);
        }
        other => panic!("unexpected {other:?}"),
    }
    let mut late = Person::login(&all[2], "Kim", "late-device").await;
    late.open(&key, Some(ORG)).await;
    assert_eq!(late.missed(&key).await, vec![at_ana.clone()]);
    drop(late);
    for person in [&mut kim, &mut sam, &mut tablet, &mut ana] {
        while person.pull(Duration::from_millis(200)).await {}
        person.room.clear();
    }

    // Kim, on the hub, talks: both other servers hear her, one copy
    // each however many listen there.
    let kim_own = kim.talk(&key, b"kim's note", b"kim's token").await;
    let (sam_hears, from) = sam.started().await;
    assert_eq!(from, kim_sub);
    assert_eq!(tablet.started().await, (sam_hears, kim_sub));
    let (ana_hears, _) = ana.started().await;
    kim.frames(0..4, 2).await;
    sam.hears_frames(sam_hears, 0..4, 2).await;
    tablet.hears_frames(sam_hears, 0..4, 2).await;
    ana.hears_frames(ana_hears, 0..4, 2).await;
    kim.ask(RoomRequest::TalkEnd).await;
    assert_eq!(sam.ended().await.0, sam_hears);
    assert_eq!(ana.ended().await.0, ana_hears);
    assert_ne!(sam_hears, sam_stream);
    let _ = kim_own;

    // Ana, on the third server, talks: the second server hears her
    // through the hub.
    let ana_own = ana.talk(&key, b"ana's note", b"ana's token").await;
    let (kim_hears, from) = kim.started().await;
    assert_eq!(from, ana_sub);
    let (sam_hears, from) = sam.started().await;
    assert_eq!(from, ana_sub);
    ana.frames(0..4, 3).await;
    kim.hears_frames(kim_hears, 0..4, 3).await;
    sam.hears_frames(sam_hears, 0..4, 3).await;
    tablet.started().await;
    tablet.hears_frames(sam_hears, 0..4, 3).await;

    // Her connection closes while she talks: the turn ends for
    // everyone.
    drop(ana);
    assert_eq!(kim.ended().await.0, kim_hears);
    assert_eq!(sam.ended().await.0, sam_hears);
    let _ = ana_own;

    // Sam deletes his voice message with his token: it goes from the
    // hub and from every server that kept it.
    let mut ana = Person::login(&all[2], "Ana", "ana-device").await;
    ana.open(&key, Some(ORG)).await;
    sam.ask(RoomRequest::Remove {
        room: room.clone(),
        seq: at_sam.seq,
        admin: None,
        token: Some(b"sam's token".to_vec()),
    })
    .await;
    let removed = |seq: u64| RoomEvent::Removed {
        room: room.clone(),
        seq,
    };
    assert_eq!(
        kim.find(|e| matches!(e, RoomEvent::Removed { .. }).then_some(e))
            .await,
        removed(at_hub.seq)
    );
    assert_eq!(
        sam.find(|e| matches!(e, RoomEvent::Removed { .. }).then_some(e))
            .await,
        removed(at_sam.seq)
    );
    assert_eq!(
        ana.find(|e| matches!(e, RoomEvent::Removed { .. }).then_some(e))
            .await,
        removed(at_ana.seq)
    );
    assert!(ana.missed(&key).await.is_empty());
}

/// A talker on a follower who lets go straight after talking, as a busy
/// app does: the turn's frames go to the hub on the voice link and its
/// end on the live link, and the end must not overtake them. Each turn
/// is heard whole at the hub.
#[tokio::test(flavor = "multi_thread")]
async fn frames_sent_just_before_letting_go_are_heard() {
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    let (key, [mut kim, mut sam, mut tablet, mut ana], _) = three_in_a_room(&all).await;
    let mut lost = Vec::new();
    for round in 0..30u32 {
        sam.talk(&key, b"note", b"token").await;
        let (kim_stream, _) = kim.started().await;
        sam.frames(0..5, 1).await;
        sam.ask(RoomRequest::TalkEnd).await;
        assert_eq!(kim.ended().await.0, kim_stream);
        // What is on its way still counts.
        while kim.pull(Duration::from_millis(300)).await {}
        let heard = kim
            .audio
            .drain(..)
            .filter(|f| AudioDown::decode(f).is_ok_and(|d| d.stream == kim_stream))
            .count();
        if heard < 5 {
            lost.push((round, heard));
        }
        for person in [&mut sam, &mut tablet, &mut ana] {
            while person.pull(Duration::from_millis(50)).await {}
            person.room.clear();
            person.audio.clear();
        }
        kim.room.clear();
    }
    assert!(
        lost.is_empty(),
        "turns not heard whole (round, frames of 5): {lost:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_voice_message_waits_for_a_server_with_nobody_connected() {
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&all[0], &all[1]);
    let key = RoomKey::random();
    let (mut kim, _) = Person::member(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    groups::pair(&mut kim, &mut sam, &key).await;

    // Sam goes: his server has no link to the hub any more.
    let offline = sam.unplug();
    kim.find(|e| matches!(e, RoomEvent::Left { .. }).then_some(()))
        .await;

    kim.talk(&key, b"kim's note", b"token").await;
    kim.frames(0..3, 4).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    kim.ask(RoomRequest::TalkEnd).await;
    let at_hub = kim.stored().await;

    // It was delivered meanwhile: he finds it when he comes back.
    for _ in 0..100 {
        if net.db.hub_items(&key.id(), ORG).await.unwrap() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut sam = Person::resume(net, "Sam", offline).await;
    sam.rebind(&key).await;
    sam.open_bare(&key, Some(ORG)).await;
    let turns = sam.missed(&key).await;
    assert_eq!(turns.len(), 1);
    assert_eq!(
        (turns[0].millis, &turns[0].note),
        (at_hub.millis, &at_hub.note)
    );
    sam.ask(RoomRequest::FetchTurn {
        room: key.id(),
        seq: turns[0].seq,
    })
    .await;
    assert!(matches!(
        sam.event().await,
        RoomEvent::Turn { frames, .. } if frames == vec![vec![4u8; 20]; 3]
    ));
}

type Pushed = tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>;

/// A push service on a local port: gives the endpoint of one
/// subscription there and what is posted to it.
async fn push_service() -> (String, Pushed) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/up/{id}",
        axum::routing::post(move |body: axum::body::Bytes| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body.to_vec());
                axum::http::StatusCode::CREATED
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/up/sam", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn talk_on_another_server_wakes_a_sleeping_device() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use web_push_native::p256;
    use web_push_native::p256::elliptic_curve::sec1::ToSec1Point;

    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&all[0], &all[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let key = shared(org, "Den", &kim).await;
    let room = key.id();
    kim.open_bare(&key, None).await;
    kim.start(&key).await;

    // Sam's phone opens the room on Kim's server and sets a watch with
    // its own server. The hub never sees the subscription.
    let (endpoint, mut pushed) = push_service().await;
    let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
    let p256dh = URL_SAFE_NO_PAD.encode(secret.public_key().to_sec1_point(false).as_bytes());
    let auth = [9u8; 16];
    let mut phone = Person::login(net, "Sam", "sam-phone").await;
    phone.open(&key, Some(ORG)).await;
    // Each device has a push address of its own at the service.
    let watch = |id: &str, endpoint: &str| RoomRequest::Watch {
        room: room.clone(),
        watch: id.into(),
        endpoint: endpoint.into(),
        p256dh: p256dh.clone(),
        auth: URL_SAFE_NO_PAD.encode(auth),
    };
    let ana_endpoint = endpoint.replace("/up/sam", "/up/ana");
    let watches = || async {
        net.db
            .watches(&hermod_server::db::hub_key(&room, ORG))
            .await
            .unwrap()
            .len()
    };
    phone.ask(watch("watch-1", &endpoint)).await;
    for _ in 0..100 {
        if watches().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(watches().await, 1);
    assert!(org.db.watches(&room).await.unwrap().is_empty());

    // While the phone listens, talk wakes nobody.
    kim.talk(&key, b"note", b"token").await;
    phone.started().await;
    kim.ask(RoomRequest::TalkEnd).await;
    phone.ended().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pushed.recv())
            .await
            .is_err(),
        "a push arrived"
    );

    // Another device on Sam's server, with a watch of its own, keeps
    // the link up; the phone goes to sleep. Talk wakes the phone,
    // naming only the room, and not the device that listens.
    let mut ana = Person::login(net, "Ana", "ana-device").await;
    ana.open(&key, Some(ORG)).await;
    ana.ask(watch("watch-2", &ana_endpoint)).await;
    for _ in 0..100 {
        if watches().await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(phone);
    kim.find(|e| matches!(e, RoomEvent::Left { .. }).then_some(()))
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    kim.talk(&key, b"note", b"token").await;
    kim.ask(RoomRequest::TalkEnd).await;
    let body = tokio::time::timeout(WAIT, pushed.recv())
        .await
        .expect("no push arrived")
        .unwrap();
    let plain = web_push_native::decrypt(body, &secret, &auth).unwrap();
    assert_eq!(
        serde_json::from_slice::<PushEvent>(&plain).unwrap(),
        PushEvent::Talk { room: room.clone() }
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pushed.recv())
            .await
            .is_err(),
        "a device that listens was woken"
    );

    // Nobody of Sam's server is connected: there is no link, and the
    // hub says so with a request instead. The phone was woken a moment
    // ago and is left alone; the other device is woken now.
    drop(ana);
    kim.find(|e| matches!(e, RoomEvent::Left { .. }).then_some(()))
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    kim.talk(&key, b"note", b"token").await;
    kim.ask(RoomRequest::TalkEnd).await;
    let body = tokio::time::timeout(WAIT, pushed.recv())
        .await
        .expect("no push arrived")
        .unwrap();
    let plain = web_push_native::decrypt(body, &secret, &auth).unwrap();
    assert_eq!(
        serde_json::from_slice::<PushEvent>(&plain).unwrap(),
        PushEvent::Talk { room: room.clone() }
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pushed.recv())
            .await
            .is_err(),
        "a device was woken twice in a minute"
    );
}

/// A push service on a local port, as [`push_service`], that says
/// which subscription each push went to: its base, to which a
/// subscription's name is added, and the names pushed to.
async fn push_service_by_name() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/up/{id}",
        axum::routing::post(
            move |axum::extract::Path(id): axum::extract::Path<String>| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(id);
                    axum::http::StatusCode::CREATED
                }
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/up/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (base, rx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_that_floods_wakes_wakes_each_device_once() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hermod_server::federation::Federation;
    use web_push_native::p256;
    use web_push_native::p256::elliptic_curve::sec1::ToSec1Point;

    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&all[0], &all[1]);
    let (mut kim, _) = Person::member(org, "Kim").await;
    let one = shared(org, "Den", &kim).await;
    let two = shared(org, "Garden", &kim).await;
    for key in [&one, &two] {
        kim.open_bare(key, None).await;
        kim.start(key).await;
    }

    // Sam's phone watches both rooms on Kim's server, and Ana's device
    // the first. Each device has its own push address.
    let (base, mut pushed) = push_service_by_name().await;
    let secret = p256::SecretKey::from_slice(&[7u8; 32]).unwrap();
    let p256dh = URL_SAFE_NO_PAD.encode(secret.public_key().to_sec1_point(false).as_bytes());
    let watch = |key: &RoomKey, id: &str, device: &str| RoomRequest::Watch {
        room: key.id(),
        watch: id.into(),
        endpoint: format!("{base}{device}"),
        p256dh: p256dh.clone(),
        auth: URL_SAFE_NO_PAD.encode([9u8; 16]),
    };
    let watches = |key: &RoomKey| {
        let filed = hermod_server::db::hub_key(&key.id(), ORG);
        async move { net.db.watches(&filed).await.unwrap().len() }
    };
    let mut phone = Person::login(net, "Sam", "sam-phone").await;
    let mut ana = Person::login(net, "Ana", "ana-device").await;
    phone.open(&one, Some(ORG)).await;
    phone.open(&two, Some(ORG)).await;
    ana.open(&one, Some(ORG)).await;
    phone.ask(watch(&one, "phone-1", "phone")).await;
    phone.ask(watch(&two, "phone-2", "phone")).await;
    ana.ask(watch(&one, "ana-1", "ana")).await;
    for _ in 0..100 {
        if watches(&one).await == 2 && watches(&two).await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!((watches(&one).await, watches(&two).await), (2, 1));
    // Both go to sleep.
    drop(phone);
    drop(ana);
    for _ in 0..3 {
        kim.find(|e| matches!(e, RoomEvent::Left { .. }).then_some(()))
            .await;
    }

    // Kim's server asks for wakes about both rooms, over and over,
    // past the once a minute a hub keeps to.
    let hub = Federation::open(&org.db, &org.config).await.unwrap();
    for _ in 0..10 {
        for key in [&one, &two] {
            let body = serde_json::to_vec(&serde_json::json!({ "room": key.id() })).unwrap();
            hub.post_bytes(NET, "/wake", body.into()).await.unwrap();
        }
    }
    // The phone is woken once, not once for each room; Ana's device is
    // woken too.
    let mut woken = Vec::new();
    while let Ok(Some(device)) = tokio::time::timeout(Duration::from_secs(1), pushed.recv()).await {
        woken.push(device);
    }
    woken.sort();
    assert_eq!(woken, ["ana", "phone"]);
}

// --- a hub that is not what it should be ---------------------------------------

type HubLink = axum::extract::ws::WebSocket;

/// A voice link a follower opened to the hostile hub. Its stream is
/// kept, so the link stays open.
struct HubVoice {
    conn: quinn::Connection,
    _stream: (quinn::SendStream, quinn::RecvStream),
}

/// Takes voice links as a hub does, with a certificate of its own, and
/// whatever ticket: the port, the certificate's SHA-256, and the links
/// followers open.
fn hostile_voice() -> (u16, String, tokio::sync::mpsc::UnboundedReceiver<HubVoice>) {
    use sha2::Digest;
    let made = rcgen::generate_simple_self_signed(vec![EDU.to_string()]).unwrap();
    let cert = made.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
    let sha256 = hex::encode(sha2::Sha256::digest(&cert));
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tls.alpn_protocols = vec![hermod_proto::federation::S2S_ALPN.to_vec()];
    let config = quinn::ServerConfig::with_crypto(std::sync::Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                // The ticket's frame: a four-byte length and 32 bytes.
                let mut ticket = [0u8; 36];
                if recv.read_exact(&mut ticket).await.is_err() {
                    return;
                }
                let taken = [0, 0, 0, 1, hermod_proto::federation::VOICE_OK];
                if send.write_all(&taken).await.is_err() {
                    return;
                }
                let _ = tx.send(HubVoice {
                    conn,
                    _stream: (send, recv),
                });
            });
        }
    });
    (port, sha256, rx)
}

/// A server in place of `EDU` that is not what it should be: it
/// publishes a discovery document and takes a follower's live link and
/// its voice link, and the test says on them whatever a faulty or
/// hostile hub might. Gives where it is, and the links followers open.
async fn hostile_hub() -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<HubLink>,
    tokio::sync::mpsc::UnboundedReceiver<HubVoice>,
) {
    // A real server's document, with the endpoint moved here.
    let real = servers(&[EDU], |_, _| {}).await;
    let at = real[0].url.replace("ws://", "http://").replace("/ws", "");
    let text = reqwest::get(format!("{at}/.well-known/hermod"))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut document: serde_json::Value = serde_json::from_slice(&text).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    document["federation"]["endpoint"] = format!("{base}/s2s/1").into();
    let (port, sha256, voices) = hostile_voice();
    document["federation"]["quic"] = serde_json::json!({"port": port, "cert_sha256": sha256});
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let app = axum::Router::new()
        .route(
            "/s2s/1/quic-ticket",
            axum::routing::post(|| async {
                axum::Json(hermod_proto::federation::QuicTicket {
                    ticket: vec![7; hermod_proto::federation::TICKET_LEN],
                })
            }),
        )
        .route(
            "/.well-known/hermod",
            axum::routing::get(move || {
                let document = document.clone();
                async move { axum::Json(document) }
            }),
        )
        .route(
            "/s2s/1/ws",
            axum::routing::get(move |upgrade: axum::extract::ws::WebSocketUpgrade| {
                let tx = tx.clone();
                async move {
                    upgrade
                        .max_message_size(hermod_proto::MAX_FRAME)
                        .on_upgrade(move |socket| async move {
                            let _ = tx.send(socket);
                        })
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (base, rx, voices)
}

async fn hub_says(link: &mut HubLink, frame: &LinkFrame) {
    let text = serde_json::to_string(frame).unwrap();
    link.send(axum::extract::ws::Message::Text(text.into()))
        .await
        .unwrap();
}

/// Sends an audio frame down the voice link.
fn hub_audio(voice: &HubVoice, stream: u32, seq: u32, fill: u8) {
    let frame = AudioDown {
        stream,
        seq,
        payload: vec![fill; 20],
    };
    voice.conn.send_datagram(frame.encode().into()).unwrap();
}

/// The next frame the follower sends, or `None` once it closed the
/// link.
async fn hub_hears(link: &mut HubLink) -> Option<LinkFrame> {
    use axum::extract::ws::Message;
    loop {
        let msg = tokio::time::timeout(WAIT, link.next())
            .await
            .expect("the follower said nothing");
        match msg {
            Some(Ok(Message::Text(text))) => {
                return Some(serde_json::from_str(text.as_str()).unwrap());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return None,
        }
    }
}

#[tokio::test]
async fn a_public_open_drops_ticket_material_in_both_directions() {
    let (base, mut links, _voices) = hostile_hub().await;
    let all = servers(&[NET], |_, f| {
        f.test_peers.insert(EDU.into(), base.clone());
    })
    .await;
    let (mut sam, secret) = Person::with_keys(&all[0], "Sam").await;
    let key = RoomKey::for_channel("Garden", EDU, hermod_proto::Reach::Federated);
    let room = key.id();
    let pass = test_ticket(&key);
    let accept = sam.accept(&key, &pass, 0, false).unwrap();
    let ticket = secret.sign_ticket(
        &room,
        &sam.address,
        (&pass.hash(), &pass.key()),
        &hermod_proto::TicketTerms {
            label: Some("private label".into()),
            ..Default::default()
        },
        unix_now(),
    );
    sam.ask_open_with(&key, Some(EDU), &pass).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .unwrap()
        .unwrap();
    let Some(LinkFrame::Conn { conn, .. }) = hub_hears(&mut hub).await else {
        panic!("no login")
    };
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::Open { accept: None, .. },
            ..
        })
    ));
    // Even a host that omits the channel and sends a signed ticket
    // cannot turn the public id into a private room.
    hub_says(
        &mut hub,
        &LinkFrame::Events {
            to: vec![conn],
            event: RoomEvent::Opened {
                room: room.clone(),
                sub: 1,
                exists: true,
                others: vec![],
                talk_limit: 60,
                quality: hermod_proto::moderation::VoiceQuality::High,
                packet_ms: hermod_proto::moderation::PacketLength::Ms10,
                channel: None,
                retention: hermod_proto::Retention::ANY,
                last: 0,
                ticket: Some(ticket),
                accept: Some(Box::new(accept)),
            },
        },
    )
    .await;
    sam.find(|e| {
        if let RoomEvent::Opened {
            room: received,
            ticket,
            accept,
            ..
        } = e
        {
            assert_eq!(received, room);
            assert!(ticket.is_none() && accept.is_none());
            Some(())
        } else {
            None
        }
    })
    .await;
}

#[tokio::test]
async fn a_hub_that_is_not_what_it_should_be_is_not_believed() {
    let (base, mut links, mut voices) = hostile_hub().await;
    let all = servers(&[NET], |_, federation| {
        federation.test_peers.insert(EDU.into(), base.clone());
    })
    .await;
    let key = RoomKey::random();
    let room = key.id();
    let other = RoomKey::random().id();
    let mut sam = Person::login(&all[0], "Sam", "sam-device").await;
    sam.ask_open(&key, Some(EDU)).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .expect("no link was opened")
        .unwrap();
    // The voice link comes beside it.
    let voice = tokio::time::timeout(WAIT, voices.recv())
        .await
        .expect("no voice link was opened")
        .unwrap();
    let conn = match hub_hears(&mut hub).await {
        Some(LinkFrame::Conn { conn, account, .. }) => {
            assert_eq!(account, sam.address);
            conn
        }
        other => panic!("unexpected {other:?}"),
    };
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::Open { watch: None, .. },
            ..
        })
    ));
    let to_sam = |event: RoomEvent| LinkFrame::Events {
        to: vec![conn],
        event,
    };
    hub_says(
        &mut hub,
        &to_sam(RoomEvent::Opened {
            room: room.clone(),
            sub: 1,
            exists: true,
            others: vec![2],
            talk_limit: 60,
            quality: hermod_proto::moderation::VoiceQuality::High,
            packet_ms: hermod_proto::moderation::PacketLength::Ms10,
            channel: None,
            retention: hermod_proto::Retention::ANY,
            last: 0,
            ticket: None,
            accept: None,
        }),
    )
    .await;
    sam.find(|e| matches!(e, RoomEvent::Opened { .. }).then_some(()))
        .await;
    let started = |room: &str, stream: u32| RoomEvent::TalkStarted {
        room: room.into(),
        stream,
        from: 2,
        note: b"note".to_vec(),
    };

    // Audio for a turn nobody was told of goes nowhere. Neither does a
    // turn in a room he did not open, or what the hub stored, said as
    // an event.
    hub_audio(&voice, 99, 0, 9);
    hub_says(&mut hub, &to_sam(started(&other, 3))).await;
    hub_audio(&voice, 3, 0, 9);
    // Audio on the live link would close it: it carries none.

    hub_says(
        &mut hub,
        &to_sam(RoomEvent::TurnStored {
            room: room.clone(),
            turn: TurnInfo {
                seq: 1,
                at: 0,
                millis: 1000,
                size: 100,
                epoch: 0,
                note: b"note".to_vec(),
            },
        }),
    )
    .await;
    hub_says(
        &mut hub,
        &LinkFrame::Wake {
            room: other.clone(),
        },
    )
    .await;
    sam.quiet().await;

    // Audio that comes before its turn's start, as datagrams on the
    // voice link can, waits a moment for the start on the live link,
    // and reaches him after it.
    for seq in 0..3 {
        hub_audio(&voice, 6, seq, 6);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    hub_says(&mut hub, &to_sam(started(&room, 6))).await;
    let (early, _) = sam.started().await;
    sam.hears_frames(early, 0..3, 6).await;
    hub_says(
        &mut hub,
        &to_sam(RoomEvent::TalkEnded {
            room: room.clone(),
            stream: 6,
            reason: None,
        }),
    )
    .await;
    assert_eq!(sam.ended().await, (early, None));

    // A turn in his room reaches him under a number of his own server,
    // with its audio.
    hub_says(&mut hub, &to_sam(started(&room, 5))).await;
    let (own, from) = sam.started().await;
    assert_eq!(from, 2);
    assert_ne!(own, 5);
    for seq in 0..3 {
        hub_audio(&voice, 5, seq, 4);
        // One datagram to a packet, so they arrive in this order.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sam.hears_frames(own, 0..3, 4).await;

    // More than anyone talks is cut to what one device may send.
    for seq in 0..600 {
        hub_audio(&voice, 5, 10 + seq, 4);
        if seq % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    while sam.pull(Duration::from_millis(300)).await {}
    assert!(
        sam.audio.len() >= 90 && sam.audio.len() < 400,
        "{} frames were passed on",
        sam.audio.len()
    );
    sam.audio.clear();

    // Once the turn ended, its audio goes nowhere.
    hub_says(
        &mut hub,
        &to_sam(RoomEvent::TalkEnded {
            room: room.clone(),
            stream: 5,
            reason: None,
        }),
    )
    .await;
    assert_eq!(sam.ended().await, (own, None));
    tokio::time::sleep(Duration::from_secs(2)).await;
    hub_audio(&voice, 5, 700, 4);
    sam.quiet().await;

    // A hub has no more turns going than there are rooms open with it,
    // and a few to spare.
    for stream in 100..160 {
        hub_says(&mut hub, &to_sam(started(&room, stream))).await;
    }
    while sam.pull(Duration::from_millis(300)).await {}
    let told = sam
        .room
        .iter()
        .filter(|e| matches!(e, RoomEvent::TalkStarted { .. }))
        .count();
    assert!((1..=17).contains(&told), "{told} turns were passed on");
    sam.room.clear();

    // What it delivers as stored voice is kept once, only for a room
    // he opened there, and only if it is no more than a turn can be.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let turn = |id: u64, room: &str, seq: u64, frames: Vec<Vec<u8>>, note: usize| Delivery {
        id,
        room: room.into(),
        at: now,
        item: DeliveryItem::Turn {
            seq,
            epoch: 3,
            millis: 1500,
            note: vec![8; note],
            from: 0,
            frames,
            more: false,
        },
    };
    let small = vec![vec![6u8; 20]; 4];
    hub_says(
        &mut hub,
        &LinkFrame::Deliver {
            deliveries: vec![
                turn(1, &other, 7, small.clone(), 10),
                turn(2, &room, 0, small.clone(), 10),
                turn(3, &room, 8, small.clone(), hermod_proto::MAX_NOTE + 1),
                turn(4, &room, 9, Vec::new(), 10),
                turn(5, &room, 7, small.clone(), 10),
                turn(6, &room, 7, small.clone(), 10),
            ],
        },
    )
    .await;
    // Too long a voice message comes in parts, one delivery each, and
    // is not kept.
    let too_long = vec![vec![6u8; 1000]; hermod_proto::MAX_STORED_TURN / 1000 + 1];
    let parts = hermod_proto::turn_parts(&too_long);
    let last = 6 + parts.len() as u64;
    for (n, (from, frames)) in parts.iter().enumerate() {
        let mut part = turn(7 + n as u64, &room, 10, frames.to_vec(), 10);
        if let DeliveryItem::Turn { from: at, more, .. } = &mut part.item {
            *at = *from;
            *more = n + 1 < parts.len();
        }
        hub_says(
            &mut hub,
            &LinkFrame::Deliver {
                deliveries: vec![part],
            },
        )
        .await;
    }
    loop {
        match hub_hears(&mut hub).await {
            Some(LinkFrame::Delivered { through }) if through == last => break,
            Some(_) => continue,
            None => panic!("the follower closed the link"),
        }
    }
    let stored = sam.stored().await;
    assert_eq!((stored.millis, stored.epoch), (1500, 3));
    sam.quiet().await;
    assert_eq!(sam.missed(&key).await, vec![stored.clone()]);
    sam.ask(RoomRequest::FetchTurn {
        room: room.clone(),
        seq: stored.seq,
    })
    .await;
    assert!(matches!(
        sam.event().await,
        RoomEvent::Turn { frames, .. } if frames == small
    ));

    // A hub that says what only a follower says is cut off, and he is
    // told it cannot be reached.
    hub_says(&mut hub, &LinkFrame::Gone { conn }).await;
    assert!(matches!(
        sam.find(|e| matches!(e, RoomEvent::Unreachable { .. }).then_some(e))
            .await,
        RoomEvent::Unreachable { hub, .. } if hub == EDU
    ));
}

/// A hub gives the floor to a device that asked it for the floor, and
/// to no other: a grant nobody asked for would take the audio of a
/// device that is talking in another conversation, and the end of its
/// talking with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_gives_the_floor_only_to_a_device_that_asked() {
    let (base, mut links, mut voices) = hostile_hub().await;
    let all = servers(&[NET], |_, federation| {
        federation.test_peers.insert(EDU.into(), base.clone());
    })
    .await;
    let key = RoomKey::random();
    let room = key.id();
    let (mut sam, _) = Person::member(&all[0], "Sam").await;
    let (mut kim, _) = Person::member(&all[0], "Kim").await;
    // A conversation on their own server.
    let local = RoomKey::random();
    groups::pair(&mut kim, &mut sam, &local).await;

    // Sam has a room open at the hub too.
    sam.ask_open(&key, Some(EDU)).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .expect("no link was opened")
        .unwrap();
    let _voice = tokio::time::timeout(WAIT, voices.recv())
        .await
        .expect("no voice link was opened")
        .unwrap();
    let Some(LinkFrame::Conn { conn, .. }) = hub_hears(&mut hub).await else {
        panic!("no connection was named");
    };
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::Open { .. },
            ..
        })
    ));
    let to_sam = |event: RoomEvent| LinkFrame::Events {
        to: vec![conn],
        event,
    };
    hub_says(
        &mut hub,
        &to_sam(RoomEvent::Opened {
            room: room.clone(),
            sub: 1,
            exists: true,
            others: Vec::new(),
            talk_limit: 60,
            quality: hermod_proto::moderation::VoiceQuality::High,
            packet_ms: hermod_proto::moderation::PacketLength::Ms10,
            channel: None,
            retention: hermod_proto::Retention::ANY,
            last: 0,
            ticket: None,
            accept: None,
        }),
    )
    .await;
    sam.find(|e| matches!(e, RoomEvent::Opened { .. }).then_some(()))
        .await;

    // Sam talks in the conversation on his own server. The hub says he
    // has the floor in its room, which he did not ask for.
    let stream = sam.talk(&local, b"note", b"token").await;
    kim.started().await;
    hub_says(
        &mut hub,
        &to_sam(RoomEvent::TalkGranted {
            room: room.clone(),
            stream: 1,
        }),
    )
    .await;
    sam.quiet().await;
    // Kim still hears him, and the end of his talking.
    sam.frames(0..3, 7).await;
    kim.hears_frames(stream, 0..3, 7).await;
    sam.ask(RoomRequest::TalkEnd).await;
    assert_eq!(kim.ended().await.0, stream);

    // He asks the hub for the floor: now its grant is his.
    sam.ask(RoomRequest::TalkStart {
        room: room.clone(),
        note: b"note".to_vec(),
        quality: hermod_proto::moderation::VoiceQuality::High,
        admin: None,
        owner: None,
    })
    .await;
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::TalkStart { .. },
            ..
        })
    ));
    hub_says(
        &mut hub,
        &to_sam(RoomEvent::TalkGranted {
            room: room.clone(),
            stream: 2,
        }),
    )
    .await;
    sam.find(|e| matches!(e, RoomEvent::TalkGranted { .. }).then_some(()))
        .await;
    // Asked once, granted once: a second grant is not his.
    hub_says(
        &mut hub,
        &to_sam(RoomEvent::TalkGranted {
            room: room.clone(),
            stream: 3,
        }),
    )
    .await;
    sam.quiet().await;
}

/// Sam of `server` opens a room at the hostile hub: the hub's end of
/// the link, the number of Sam's connection on it, and the room.
async fn opens_at_the_hub(
    server: &Server,
    links: &mut tokio::sync::mpsc::UnboundedReceiver<HubLink>,
) -> (Person, HubLink, u64, String) {
    let mut sam = Person::login(server, "Sam", "sam-device").await;
    let key = RoomKey::random();
    sam.ask_open(&key, Some(EDU)).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .expect("no link was opened")
        .unwrap();
    let Some(LinkFrame::Conn { conn, .. }) = hub_hears(&mut hub).await else {
        panic!("no connection was named");
    };
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::Open { .. },
            ..
        })
    ));
    let room = key.id();
    hub_says(
        &mut hub,
        &LinkFrame::Events {
            to: vec![conn],
            event: RoomEvent::Opened {
                room: room.clone(),
                sub: 1,
                exists: true,
                others: Vec::new(),
                talk_limit: 60,
                quality: hermod_proto::moderation::VoiceQuality::High,
                packet_ms: hermod_proto::moderation::PacketLength::Ms10,
                channel: None,
                retention: hermod_proto::Retention::ANY,
                last: 0,
                ticket: None,
                accept: None,
            },
        },
    )
    .await;
    sam.find(|e| matches!(e, RoomEvent::Opened { room: r, .. } if *r == room).then_some(()))
        .await;
    (sam, hub, conn, room)
}

/// How far the follower says it took what the hostile hub delivered.
async fn taken_through(hub: &mut HubLink) -> u64 {
    loop {
        match hub_hears(hub).await {
            Some(LinkFrame::Delivered { through }) => return through,
            Some(_) => continue,
            None => panic!("the follower closed the link"),
        }
    }
}

/// Whether the follower closed its link to the hostile hub.
async fn hub_is_cut_off(hub: &mut HubLink) -> bool {
    for _ in 0..50 {
        if hub_hears(hub).await.is_none() {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn a_hub_that_sends_more_room_events_than_it_may_loses_the_link() {
    let (base, mut links, _voices) = hostile_hub().await;
    let all = servers(&[NET], |_, federation| {
        federation.test_peers.insert(EDU.into(), base.clone());
        // Ten at once, and one more each second.
        federation.limits.hub_events_per_second = 1;
    })
    .await;
    let (mut sam, mut hub, conn, room) = opens_at_the_hub(&all[0], &mut links).await;
    // The hub sends events for the room as fast as it can. The link is
    // closed: leaving some out would give Sam another conversation than
    // everyone else has.
    for n in 0..20u32 {
        let text = serde_json::to_string(&LinkFrame::Events {
            to: vec![conn],
            event: RoomEvent::Nudged {
                room: room.clone(),
                from: 100 + n,
                data: vec![1; 8],
            },
        })
        .unwrap();
        // The link may be closed by now.
        let _ = hub
            .send(axum::extract::ws::Message::Text(text.into()))
            .await;
    }
    assert!(hub_is_cut_off(&mut hub).await, "the link stayed open");
    assert!(matches!(
        sam.find(|e| matches!(e, RoomEvent::Unreachable { .. }).then_some(e))
            .await,
        RoomEvent::Unreachable { hub, .. } if hub == EDU
    ));
    // Not all of them reached Sam.
    while sam.pull(Duration::from_millis(300)).await {}
    let nudges = sam
        .room
        .iter()
        .filter(|e| matches!(e, RoomEvent::Nudged { .. }))
        .count();
    assert!(nudges <= 10, "{nudges} events were passed on");
    // It is not dialed again at once, as a link that broke is.
    assert!(
        tokio::time::timeout(Duration::from_secs(4), links.recv())
            .await
            .is_err(),
        "the hub was dialed again at once"
    );
}

#[tokio::test]
async fn a_hub_that_sends_more_bytes_than_it_may_waits_and_then_loses_the_link() {
    let (base, mut links, _voices) = hostile_hub().await;
    let all = servers(&[NET], |_, federation| {
        federation.test_peers.insert(EDU.into(), base.clone());
        // 40 kilobytes at once, and 4 more each second.
        federation.limits.hub_kilobytes_per_second = 4;
    })
    .await;
    let (mut sam, mut hub, conn, room) = opens_at_the_hub(&all[0], &mut links).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // Five messages as long as a message may be: more than the link
    // lets through at once.
    let batch = |first: u64| LinkFrame::Deliver {
        deliveries: (first..first + 5)
            .map(|id| Delivery {
                id,
                room: room.clone(),
                at: now,
                item: DeliveryItem::Message {
                    seq: id,
                    item: hermod_proto::HistoryItem {
                        epoch: 0,
                        data: vec![9; hermod_proto::MAX_MESSAGE],
                    },
                    data: vec![9; hermod_proto::MAX_MESSAGE],
                },
            })
            .collect(),
    };
    // The batch counts as all the link lets through at once, so it fits
    // only when nothing was sent for a while. A hub that waits, as a hub
    // does, gets it through: what it sent when the room opened is let
    // through again in a tenth of a second.
    tokio::time::sleep(Duration::from_secs(2)).await;
    hub_says(&mut hub, &batch(1)).await;
    assert_eq!(taken_through(&mut hub).await, 5);
    assert_eq!(all[0].db.hub_items(&room, EDU).await.unwrap(), 5);
    // Straight after it, the next does not fit, as it would not for ten
    // seconds: it is not taken, the hub is told so, and nothing of it is
    // kept. (Sent just after the room opened instead, a batch fits
    // whenever the machine is slow enough to take that tenth of a
    // second before sending it.)
    hub_says(&mut hub, &batch(6)).await;
    assert_eq!(taken_through(&mut hub).await, 5);
    assert_eq!(all[0].db.hub_items(&room, EDU).await.unwrap(), 5);
    // A room event cannot wait. One that does not fit closes the link.
    // It is longer than the link lets through at once, so it counts as
    // all of that, and fits only once the link has let nothing through
    // for ten seconds: more than the steps since the batch take on any
    // machine, each waited for at most five. (One as long as a message
    // fit again some five seconds after the batch, which a busy machine
    // took to get here.)
    hub_says(
        &mut hub,
        &LinkFrame::Events {
            to: vec![conn],
            event: RoomEvent::Message {
                room: room.clone(),
                seq: 0,
                at: now,
                data: vec![1; 3 * hermod_proto::MAX_MESSAGE],
                kept: None,
            },
        },
    )
    .await;
    assert!(hub_is_cut_off(&mut hub).await, "the link stayed open");
    assert!(matches!(
        sam.find(|e| matches!(e, RoomEvent::Unreachable { .. }).then_some(e))
            .await,
        RoomEvent::Unreachable { hub, .. } if hub == EDU
    ));
}

// --- how long voice takes ------------------------------------------------------

/// The median, the 95th percentile and the longest of `times`, in
/// milliseconds.
fn spread(times: &mut [Duration]) -> String {
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    format!(
        "median {:.2} ms, 95th percentile {:.2} ms, longest {:.2} ms",
        ms(times[times.len() / 2]),
        ms(times[times.len() * 95 / 100]),
        ms(times[times.len() - 1])
    )
}

/// Measures what a server between a talker and a listener adds, with
/// every server on this machine: how long the floor takes to be given,
/// and how long a frame takes from the talker's socket to a listener's.
/// The network between real servers comes on top. Run it with
/// `cargo test --release --test federation voice_latency -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement, not a check"]
async fn voice_latency_across_servers() {
    const TURNS: usize = 40;
    const FRAMES: u32 = 250;
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    let (key, [mut kim, mut sam, mut tablet, mut ana], _) = three_in_a_room(&all).await;
    // Someone else on the hub, to hear Kim without any other server.
    let mut near = Person::login(&all[0], "Ana", "near-device").await;
    near.open(&key, None).await;
    for person in [&mut kim, &mut sam, &mut tablet, &mut ana, &mut near] {
        while person.pull(Duration::from_millis(200)).await {}
        person.room.clear();
    }

    // The floor: from asking to being told it is given.
    let mut own = Vec::new();
    let mut across = Vec::new();
    for _ in 0..TURNS {
        for (talker, times) in [(&mut kim, &mut own), (&mut sam, &mut across)] {
            let asked = std::time::Instant::now();
            talker.talk(&key, b"note", b"token").await;
            times.push(asked.elapsed());
            talker.ask(RoomRequest::TalkEnd).await;
            // Past the turn, and the limit on how often one may ask.
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }
    println!("floor, talker on the hub:            {}", spread(&mut own));
    println!(
        "floor, talker on another server:     {}",
        spread(&mut across)
    );
    for person in [&mut kim, &mut sam, &mut tablet, &mut ana, &mut near] {
        while person.pull(Duration::from_millis(300)).await {}
        person.room.clear();
        person.audio.clear();
    }

    // A frame: from the talker's socket to each listener's.
    async fn heard(person: &mut Person, sent: std::time::Instant) -> Duration {
        person.hears_audio().await;
        sent.elapsed()
    }
    // Kim talks on the hub.
    let (mut same, mut one) = (Vec::new(), Vec::new());
    kim.talk(&key, b"note", b"token").await;
    for seq in 0..FRAMES {
        let sent = std::time::Instant::now();
        kim.frames(seq..seq + 1, 1).await;
        let (a, b, _, _) = tokio::join!(
            heard(&mut near, sent),
            heard(&mut sam, sent),
            heard(&mut tablet, sent),
            heard(&mut ana, sent)
        );
        same.push(a);
        one.push(b);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    kim.ask(RoomRequest::TalkEnd).await;
    println!(
        "frame, hub to a listener on the hub:             {}",
        spread(&mut same)
    );
    println!(
        "frame, hub to a listener on another server:      {}",
        spread(&mut one)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Sam talks on the second server.
    let (mut shortcut, mut up, mut two) = (Vec::new(), Vec::new(), Vec::new());
    sam.talk(&key, b"note", b"token").await;
    for seq in 0..FRAMES {
        let sent = std::time::Instant::now();
        sam.frames(seq..seq + 1, 1).await;
        let (a, b, c, _) = tokio::join!(
            heard(&mut tablet, sent),
            heard(&mut kim, sent),
            heard(&mut ana, sent),
            heard(&mut near, sent)
        );
        shortcut.push(a);
        up.push(b);
        two.push(c);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    sam.ask(RoomRequest::TalkEnd).await;
    println!(
        "frame, to another device on the talker's server: {}",
        spread(&mut shortcut)
    );
    println!(
        "frame, another server to a listener on the hub:  {}",
        spread(&mut up)
    );
    println!(
        "frame, through the hub to a third server:        {}",
        spread(&mut two)
    );
}

/// The time to sign with: the clock's, but never the same twice in one
/// test, as the apps do, so nothing signed is the same as something
/// signed before.
///
/// The count is the test's own: a test's body runs on its own thread.
/// One count for all the tests ran ahead of the clock by a second for
/// each call any of them made, and past two minutes ahead a server
/// refuses what is signed, in whichever test asked last.
fn unix_now() -> u64 {
    thread_local! {
        static LAST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    LAST.with(|last| {
        let at = last.get().max(now);
        last.set(at + 1);
        at
    })
}

/// What one of a channel's staff puts where a request carries their
/// signature, from a device on another server than the channel's:
/// `action`, signed at `at` for the hub `hub`.
/// A kick of `account` from `room` that `secret` signs at `at`. These
/// servers keep no encrypted group: any group id does.
fn kick(
    secret: &AccountSecret,
    active: &groups::Active,
    account: &str,
    at: u64,
) -> SignedChannelAction {
    let p = &active.position;
    secret.sign_channel_action(
        &p.group.room,
        (&p.group.group, p.epoch),
        account,
        ActionKind::Kick,
        at,
    )
}

fn staff_signs(
    person: &Person,
    secret: &AccountSecret,
    room: &str,
    hub: &str,
    at: u64,
    action: &str,
) -> Vec<u8> {
    secret.sign_remote_admin_action(&person.challenge, room, (hub, &person.address), at, action)
}

/// The next error about a room.
async fn refused(person: &mut Person) -> String {
    loop {
        if let RoomEvent::Error { message, .. } = person.event().await {
            return message;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channels_staff_act_from_another_server() {
    use hermod_proto::moderation::{Admin, Level, NextRoster, Policy};
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, sam_secret) = Person::member(&all[1], "Sam").await;
    let (mut ana, ana_secret) = Person::member(&all[2], "Ana").await;
    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    let staff = |person: &Person, secret: &AccountSecret| Admin {
        address: person.address.clone(),
        key: secret.identity_key(),
        level: Level::Owner,
    };
    // Even a real, signed local roster cannot appoint a remote Owner.
    let mut remote = staff(&sam, &sam_secret);
    let roster_for = |remote| {
        kim_secret
            .sign_roster(&NextRoster::first(&room).roster(vec![staff(&kim, &kim_secret), remote]))
    };
    let invalid = roster_for(remote.clone());
    remote.level = Level::Admin;
    let roster = roster_for(remote);
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster: invalid,
        rules: None,
    })
    .await;
    assert!(refused(&mut kim).await.contains("staff"));
    let rules = |room: &str, version: u64, banned: &[&str]| Policy {
        room: room.into(),
        version,
        roster: 1,
        talk_limit: 30,
        banned: banned.iter().map(|b| b.to_string()).collect(),
        welcome: Some(vec![7; 32]),
        ..Policy::default()
    };
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster: roster.clone(),
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    let mut active = kim.start(&key).await;

    sam.open_bare(&key, Some(ORG)).await;
    active.witness(&mut kim, &mut sam, &key).await;
    ana.open_bare(&key, Some(ORG)).await;
    active.witness(&mut kim, &mut ana, &key).await;

    for person in [&mut kim, &mut sam, &mut ana] {
        while person.pull(Duration::from_millis(200)).await {}
        person.room.clear();
    }
    let changed = |e: RoomEvent| match e {
        RoomEvent::ChannelChanged { talk_limit, .. } => Some(talk_limit),
        _ => None,
    };

    // Rules signed on another server reach everyone, through the hub.
    sam.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: sam_secret.sign_policy(&rules(&room, 1, &[])),
    })
    .await;
    for person in [&mut kim, &mut sam, &mut ana] {
        assert_eq!(person.find(changed).await, 30);
    }

    // So does the welcome message he signs.
    sam.ask(RoomRequest::SetWelcome {
        room: room.clone(),
        epoch: active.position.epoch,
        data: b"sealed welcome".to_vec(),
        admin: Some(staff_signs(
            &sam,
            &sam_secret,
            &room,
            ORG,
            unix_now(),
            "welcome",
        )),
    })
    .await;
    for person in [&mut kim, &mut ana] {
        let data = person
            .find(|e| match e {
                RoomEvent::Welcome { data, .. } => Some(data),
                _ => None,
            })
            .await;
        assert_eq!(data, b"sealed welcome");
    }

    // Ana talks. Sam takes the floor only with a signature made for
    // this hub, by him, now, and not used before.
    let take = |admin: Vec<u8>| RoomRequest::TalkStart {
        room: room.clone(),
        note: b"note".to_vec(),
        quality: hermod_proto::moderation::VoiceQuality::High,
        admin: Some(admin),
        owner: None,
    };
    ana.talk(&key, b"note", b"ana token").await;
    sam.started().await;
    let busy = |e: RoomEvent| matches!(e, RoomEvent::Busy { .. }).then_some(());
    // As a device of the hub's own would sign it.
    sam.ask(take(sam_secret.sign_admin_action(
        &sam.challenge,
        &room,
        "talk",
    )))
    .await;
    sam.find(busy).await;
    // For another hub, at another time, or for something else.
    for field in [
        staff_signs(&sam, &sam_secret, &room, EDU, unix_now(), "talk"),
        staff_signs(&sam, &sam_secret, &room, ORG, unix_now() - 600, "talk"),
        staff_signs(&sam, &sam_secret, &room, ORG, unix_now(), "nudge"),
        // By someone who is not on the staff.
        staff_signs(&sam, &ana_secret, &room, ORG, unix_now(), "talk"),
    ] {
        sam.ask(take(field)).await;
        sam.find(busy).await;
    }
    let field = staff_signs(&sam, &sam_secret, &room, ORG, unix_now(), "talk");
    sam.ask(take(field.clone())).await;
    sam.find(|e| matches!(e, RoomEvent::TalkGranted { .. }).then_some(()))
        .await;
    let (_, reason) = ana.ended().await;
    assert!(reason.is_some(), "the floor was taken from her");
    sam.ask(RoomRequest::TalkEnd).await;
    ana.ended().await;
    // The same signature again does nothing.
    ana.talk(&key, b"note", b"ana token").await;
    sam.started().await;
    sam.ask(take(field)).await;
    sam.find(busy).await;
    ana.ask(RoomRequest::TalkEnd).await;
    sam.ended().await;

    // A channel nudge is for its staff.
    let nudge = |admin: Option<Vec<u8>>| RoomRequest::Nudge {
        room: room.clone(),
        data: b"sealed nudge".to_vec(),
        admin,
    };
    ana.ask(nudge(Some(staff_signs(
        &ana,
        &ana_secret,
        &room,
        ORG,
        unix_now(),
        "nudge",
    ))))
    .await;
    refused(&mut ana).await;
    sam.ask(nudge(Some(staff_signs(
        &sam,
        &sam_secret,
        &room,
        ORG,
        unix_now(),
        "nudge",
    ))))
    .await;
    kim.find(|e| matches!(e, RoomEvent::Nudged { .. }).then_some(()))
        .await;

    // Staff delete what someone else wrote, on every server. What they
    // sign names the item by its hash, as every server keeps it.
    ana.say(&key, active.position.epoch, b"rude", b"ana token")
        .await;
    let (kim_seq, _) = kim.hears().await;
    let (sam_seq, _) = sam.hears().await;
    let (ana_seq, _) = ana.hears().await;
    ana.say(&key, active.position.epoch, b"kind", b"another token")
        .await;
    let (kim_kind, _) = kim.hears().await;
    let (sam_kind, _) = sam.hears().await;
    ana.hears().await;
    let remove = |seq: u64, admin: Vec<u8>| RoomRequest::Remove {
        room: room.clone(),
        seq,
        admin: Some(admin),
        token: None,
    };
    // Signed for the history item the server keeps.
    let removes = |said: &[u8]| {
        hermod_proto::keys::remote_remove_action(&hermod_proto::keys::item_hash(
            &[KEPT, said].concat(),
        ))
    };
    // Not with a signature of someone who is not staff.
    sam.ask(remove(
        sam_seq,
        staff_signs(&sam, &ana_secret, &room, ORG, unix_now(), &removes(b"rude")),
    ))
    .await;
    refused(&mut sam).await;
    // Not signed for no item in particular, as it was once.
    sam.ask(remove(
        sam_seq,
        staff_signs(&sam, &sam_secret, &room, ORG, unix_now(), "remove"),
    ))
    .await;
    refused(&mut sam).await;
    // And what is signed for one item deletes no other: a server that
    // passes a deletion on cannot point it somewhere else.
    sam.ask(remove(
        sam_kind,
        staff_signs(&sam, &sam_secret, &room, ORG, unix_now(), &removes(b"rude")),
    ))
    .await;
    refused(&mut sam).await;
    assert_eq!(kim.history(&key, active.position.epoch).await.len(), 2);
    sam.ask(remove(
        sam_seq,
        staff_signs(&sam, &sam_secret, &room, ORG, unix_now(), &removes(b"rude")),
    ))
    .await;
    let removed = |e: RoomEvent| match e {
        RoomEvent::Removed { seq, .. } => Some(seq),
        _ => None,
    };
    assert_eq!(kim.find(removed).await, kim_seq);
    assert_eq!(sam.find(removed).await, sam_seq);
    assert_eq!(ana.find(removed).await, ana_seq);
    let left = |history: Vec<(u64, Vec<u8>)>| -> Vec<Vec<u8>> {
        history.into_iter().map(|(_, data)| data).collect()
    };
    assert_eq!(
        left(sam.history(&key, active.position.epoch).await),
        [b"kind".to_vec()]
    );
    assert_eq!(
        left(ana.history(&key, active.position.epoch).await),
        [b"kind".to_vec()]
    );
    assert_eq!(
        kim.history(&key, active.position.epoch).await,
        [(kim_kind, b"kind".to_vec())]
    );

    // Kicked from another server, she can come back. A kick signed
    // an hour ago is not acted on.
    sam.ask(RoomRequest::Kick {
        room: room.clone(),
        action: kick(&sam_secret, &active, &ana.address, unix_now() - 3600),
    })
    .await;
    refused(&mut sam).await;
    sam.ask(RoomRequest::Kick {
        room: room.clone(),
        action: kick(&sam_secret, &active, &ana.address.clone(), unix_now()),
    })
    .await;
    ana.find(|e| matches!(e, RoomEvent::Kicked { .. }).then_some(()))
        .await;
    active
        .carry_kick(&mut kim, &key, &roster, &ana.address)
        .await;
    ana.open_bare(&key, Some(ORG)).await;

    // Banned, she is put out once, after the rules that say so, and is
    // not let back in.
    kim.say(&key, active.position.epoch, b"kept", b"kim token")
        .await;
    ana.hears().await;
    sam.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: sam_secret.sign_policy(&rules(&room, 2, &[&ana.address])),
    })
    .await;
    ana.find(changed).await;
    ana.find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
        .await;
    ana.quiet().await;
    ana.ask_open(&key, Some(ORG)).await;
    ana.find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
        .await;

    // A ban names a whole address or a whole server.
    sam.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: sam_secret.sign_policy(&rules(&room, 3, &["ana"])),
    })
    .await;
    assert!(refused(&mut sam).await.contains("whole address"));
    // A whole server: everyone there is kept out.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: kim_secret.sign_policy(&rules(&room, 3, &[&format!("@{EDU}")])),
    })
    .await;
    sam.find(changed).await;
    let mut other = Person::login(&all[2], "Sam", "sam-edu-device").await;
    for person in [&mut ana, &mut other] {
        person.ask_open(&key, Some(ORG)).await;
        person
            .find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
            .await;
    }

    // Only the local Owner moves the channel to a new key. What
    // each server kept of the old room goes.
    assert_eq!(all[1].db.hub_items(&room, ORG).await.unwrap(), 2);
    let new_key = RoomKey::for_channel("Garden", ORG, hermod_proto::Reach::Federated);
    let new_room = new_key.id();
    let moving = |signer: &AccountSecret, signature: Vec<u8>| {
        let policy = rules(&new_room, 4, &[&format!("@{EDU}")]);
        RoomRequest::MoveChannel {
            open: false,
            room: room.clone(),
            new_room: new_room.clone(),
            auth_key: new_key.auth_key(),
            name: Some("Garden".into()),
            policy: signer.sign_policy(&policy),
            version: 4,
            move_signature: signer.sign_move(&room, &new_room, 4),
            epoch: active.position.epoch,
            data: b"sealed move note".to_vec(),
            signature,
        }
    };
    sam.ask(moving(
        &sam_secret,
        sam_secret.sign_admin_action(&sam.challenge, &room, &format!("move {new_room}")),
    ))
    .await;
    assert!(refused(&mut sam).await.contains("Owner"));
    sam.ask(moving(
        &sam_secret,
        staff_signs(
            &sam,
            &sam_secret,
            &room,
            ORG,
            unix_now(),
            &format!("move {new_room}"),
        ),
    ))
    .await;
    assert!(refused(&mut sam).await.contains("Owner"));
    kim.ask(moving(
        &kim_secret,
        kim_secret.sign_admin_action(&kim.challenge, &room, &format!("move {new_room}")),
    ))
    .await;
    for person in [&mut kim, &mut sam] {
        let went = person
            .find(|e| match e {
                RoomEvent::Moved { new_room, .. } => Some(new_room),
                _ => None,
            })
            .await;
        assert_eq!(went, new_room);
    }
    let gone = async {
        while all[1].db.hub_items(&room, ORG).await.unwrap() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(WAIT, gone)
        .await
        .expect("the old room's history stayed on the other server");
    kim.open(&new_key, None).await;
    sam.open(&new_key, Some(ORG)).await;

    // An Admin on another server cannot rename the channel:
    // names are example.org's, and its own accounts give them out. The
    // answer is the same for a name a channel on that server only has
    // and for a name nothing has.
    let staff_room = RoomKey::for_channel("Crew", ORG, hermod_proto::Reach::Local).id();
    let staff = kim_secret.sign_roster(&NextRoster::first(&staff_room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::ChannelCreate {
        name: "Crew".into(),
        roster: staff,
        rules: None,
        federated: false,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    let mut answers = Vec::new();
    // The name itself, one that looks like it, and one nothing has.
    for name in ["Crew", "Cr\u{435}w", "Nothing"] {
        let named = RoomKey::for_channel(name, ORG, hermod_proto::Reach::Federated);
        let public = rules(&named.id(), 5, &[&format!("@{EDU}")]);
        sam.ask(RoomRequest::MoveChannel {
            open: false,
            room: new_room.clone(),
            new_room: named.id(),
            auth_key: named.auth_key(),
            name: Some(name.into()),
            policy: sam_secret.sign_policy(&public),
            version: 5,
            move_signature: sam_secret.sign_move(&new_room, &named.id(), 5),
            epoch: active.position.epoch,
            data: b"sealed move note".to_vec(),
            signature: staff_signs(
                &sam,
                &sam_secret,
                &new_room,
                ORG,
                unix_now(),
                &format!("move {}", named.id()),
            ),
        })
        .await;
        answers.push(refused(&mut sam).await);
    }
    assert_eq!(
        answers[0],
        format!("Only a local Owner on {ORG} can rename a public channel.")
    );
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");

    // Neither a foreign Admin's signature nor forwarding the local
    // Owner's exact signed decision grants authority on this link.
    let mut owner = owner::Owner::bind(&all[0].url, &all[0].db, ORG, &kim_secret, &new_key).await;
    sam.ask(owner.request(&sam_secret, true)).await;
    assert!(refused(&mut sam).await.contains("Owner"));
    let request = owner.request(&kim_secret, true);
    sam.ask(request.clone()).await;
    assert!(refused(&mut sam).await.contains("Owner"));
    assert!(
        matches!(owner.submit(request).await,ServerMessage::Room{event:RoomEvent::Group {hub:None, answer}} if matches!(*answer,hermod_proto::wire::Event::Received{..}))
    );
    for person in [&mut kim, &mut sam] {
        person
            .find(|e| matches!(e, RoomEvent::Closed { .. }).then_some(()))
            .await;
    }
}

/// A channel's staff on other servers are held to their level by the
/// server that hosts the channel, whatever their own server passes on:
/// a moderator there does not act on an admin or an owner, and does not
/// change the rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staff_on_another_server_do_not_act_on_those_above_them() {
    use hermod_proto::moderation::{Admin, Level, NextRoster, Policy};
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, sam_secret) = Person::member(&all[1], "Sam").await;
    let (mut ana, ana_secret) = Person::member(&all[2], "Ana").await;
    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    let staff = |person: &Person, secret: &AccountSecret, level: Level| Admin {
        address: person.address.clone(),
        key: secret.identity_key(),
        level,
    };
    // Kim owns the channel on her server. Ana, on another, is an admin,
    // and Sam, on a third, a moderator.
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![
        staff(&kim, &kim_secret, Level::Owner),
        staff(&ana, &ana_secret, Level::Admin),
        staff(&sam, &sam_secret, Level::Moderator),
    ]));
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    let active = kim.start(&key).await;

    sam.open(&key, Some(ORG)).await;
    ana.open(&key, Some(ORG)).await;
    for person in [&mut kim, &mut sam, &mut ana] {
        while person.pull(Duration::from_millis(200)).await {}
        person.room.clear();
    }

    // The moderator signs as he should, for this hub and now, and is
    // still refused: the owner and the admin are above him.
    for above in [kim.address.clone(), ana.address.clone()] {
        sam.ask(RoomRequest::Kick {
            room: room.clone(),
            action: kick(&sam_secret, &active, &above.clone(), unix_now()),
        })
        .await;
        assert!(refused(&mut sam).await.contains("higher role"));
    }
    // He does not change the rules, to ban the admin or anyone else.
    for banned in [ana.address.clone(), format!("bo@{EDU}")] {
        sam.ask(RoomRequest::SetPolicy {
            room: room.clone(),
            policy: sam_secret.sign_policy(&Policy {
                room: room.clone(),
                version: 1,
                roster: 1,
                talk_limit: 30,
                banned: vec![banned],
                ..Policy::default()
            }),
        })
        .await;
        assert!(refused(&mut sam).await.contains("Admins or Owners"));
    }
    // Nor does he delete the channel.
    let owner = owner::Owner::bind(&all[0].url, &all[0].db, ORG, &kim_secret, &key).await;
    sam.ask(owner.request(&sam_secret, true)).await;
    assert!(refused(&mut sam).await.contains("Owner"));
    // Nobody was put out by any of it, and the channel is still there.
    for person in [&mut kim, &mut ana] {
        while person.pull(Duration::from_millis(200)).await {}
        assert!(
            !person.room.iter().any(|e| matches!(
                e,
                RoomEvent::Kicked { .. }
                    | RoomEvent::Closed { .. }
                    | RoomEvent::ChannelChanged { .. }
            )),
            "{:?}",
            person.room
        );
        person.room.clear();
    }

    // The admin, on her server, does act on the moderator below her.
    ana.ask(RoomRequest::Kick {
        room: room.clone(),
        action: kick(&ana_secret, &active, &sam.address.clone(), unix_now()),
    })
    .await;
    sam.find(|e| matches!(e, RoomEvent::Kicked { .. }).then_some(()))
        .await;
}

#[tokio::test]
async fn a_follower_keeps_its_own_people_to_a_channels_bans() {
    use hermod_proto::moderation::{Admin, ChannelState, Level, NextRoster, Policy};
    let (base, mut links, _voices) = hostile_hub().await;
    let all = servers(&[NET], |_, federation| {
        federation.test_peers.insert(EDU.into(), base.clone());
    })
    .await;
    let key = RoomKey::random();
    let room = key.id();
    let owner = AccountSecret::generate();
    let roster = owner.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: at("owner", EDU),
        key: owner.identity_key(),
        level: Level::Owner,
    }]));
    // The channel as its owner signed it, with `banned` shut out, and
    // people taken only from `servers` if any are named.
    let channel = |version: u64, banned: &str, servers: &[&str]| {
        let rules = owner.sign_policy(&Policy {
            room: room.clone(),
            version,
            roster: 1,
            banned: vec![banned.into()],
            servers: servers.iter().map(|s| s.to_string()).collect(),
            private: true,
            ..Policy::default()
        });
        ChannelState::start_with(&room, roster.clone(), Some(rules), true).unwrap()
    };
    let opened = |conn: u64, channel: ChannelState| LinkFrame::Events {
        to: vec![conn],
        event: RoomEvent::Opened {
            room: room.clone(),
            sub: 1,
            exists: true,
            others: Vec::new(),
            talk_limit: 60,
            quality: hermod_proto::moderation::VoiceQuality::High,
            packet_ms: hermod_proto::moderation::PacketLength::Ms10,
            channel: Some(channel),
            retention: hermod_proto::Retention::ANY,
            last: 0,
            ticket: None,
            accept: None,
        },
    };
    let mut sam = Person::login(&all[0], "Sam", "sam-device").await;
    let mut ana = Person::login(&all[0], "Ana", "ana-device").await;

    // The hub lets Sam in, though the rules it sends ban him: his own
    // server does not, and leaves the room for him.
    sam.ask_open(&key, Some(EDU)).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .expect("no link was opened")
        .unwrap();
    let Some(LinkFrame::Conn { conn: sam_conn, .. }) = hub_hears(&mut hub).await else {
        panic!("no connection was named");
    };
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::Open { .. },
            ..
        })
    ));
    hub_says(&mut hub, &opened(sam_conn, channel(1, &sam.address, &[]))).await;
    sam.find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
        .await;
    match hub_hears(&mut hub).await {
        Some(LinkFrame::Request {
            conn,
            request: RoomRequest::Leave { room: left },
        }) => assert_eq!((conn, left), (sam_conn, room.clone())),
        other => panic!("unexpected {other:?}"),
    }
    // Nothing of the room is his to ask for.
    sam.ask(RoomRequest::History {
        room: room.clone(),
        after: 0,
        limit: 50,
    })
    .await;
    refused(&mut sam).await;

    // With no room open there any more, the link closes.
    loop {
        match hub_hears(&mut hub).await {
            Some(LinkFrame::Gone { .. }) => continue,
            None => break,
            other => panic!("unexpected {other:?}"),
        }
    }

    // Ana is not banned, and comes in.
    ana.ask_open(&key, Some(EDU)).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .expect("no link was opened")
        .unwrap();
    let Some(LinkFrame::Conn { conn: ana_conn, .. }) = hub_hears(&mut hub).await else {
        panic!("no connection was named");
    };
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::Open { .. },
            ..
        })
    ));
    hub_says(&mut hub, &opened(ana_conn, channel(1, &sam.address, &[]))).await;
    ana.find(|e| matches!(e, RoomEvent::Opened { .. }).then_some(()))
        .await;

    // New rules ban her whole server. The hub does not put her out:
    // her own server does, after the rules that say so.
    hub_says(
        &mut hub,
        &LinkFrame::Events {
            to: vec![ana_conn],
            event: RoomEvent::ChannelChanged {
                room: room.clone(),
                state: channel(2, &format!("@{NET}"), &[]),
                talk_limit: 60,
            },
        },
    )
    .await;
    ana.find(|e| matches!(e, RoomEvent::ChannelChanged { .. }).then_some(()))
        .await;
    ana.find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
        .await;
    match hub_hears(&mut hub).await {
        Some(LinkFrame::Request {
            conn,
            request: RoomRequest::Leave { room: left },
        }) => assert_eq!((conn, left), (ana_conn, room.clone())),
        other => panic!("unexpected {other:?}"),
    }
    ana.quiet().await;
    loop {
        match hub_hears(&mut hub).await {
            Some(LinkFrame::Gone { .. }) => continue,
            None => break,
            other => panic!("unexpected {other:?}"),
        }
    }

    // The same for a list of servers that leaves this one out: the hub
    // lets Kim in, and her own server does not.
    let mut bo = Person::login(&all[0], "Kim", "kim-device").await;
    bo.ask_open(&key, Some(EDU)).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .expect("no link was opened")
        .unwrap();
    let Some(LinkFrame::Conn { conn: bo_conn, .. }) = hub_hears(&mut hub).await else {
        panic!("no connection was named");
    };
    assert!(matches!(
        hub_hears(&mut hub).await,
        Some(LinkFrame::Request {
            request: RoomRequest::Open { .. },
            ..
        })
    ));
    hub_says(
        &mut hub,
        &opened(bo_conn, channel(3, &sam.address, &[EDU, ORG])),
    )
    .await;
    bo.find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
        .await;
    match hub_hears(&mut hub).await {
        Some(LinkFrame::Request {
            conn,
            request: RoomRequest::Leave { room: left },
        }) => assert_eq!((conn, left), (bo_conn, room.clone())),
        other => panic!("unexpected {other:?}"),
    }
}

/// Asks as server staff, and gives what the server said was done.
async fn staff_asks(person: &mut Person, request: hermod_proto::AdminRequest) -> String {
    person.send(ClientMessage::Admin(request)).await;
    staff_told(person).await
}

/// What the server says was done with what a member of its staff asked.
async fn staff_told(person: &mut Person) -> String {
    loop {
        match person.next().await {
            // Staff are told of each new report as it comes.
            ServerMessage::Notice { message } if message.starts_with("A new report") => {}
            ServerMessage::Notice { message } | ServerMessage::Error { message } => {
                return message;
            }
            _ => {}
        }
    }
}

/// A new id for a report, as an app makes one.
fn report_id() -> String {
    uuid::Uuid::now_v7().as_hyphenated().to_string()
}

/// Something `from` wrote, as a reporter copies it into a report.
fn said(from: &str, text: &str) -> hermod_proto::ReportedItem {
    hermod_proto::ReportedItem {
        seq: Some(3),
        from: from.into(),
        at: 1_765_400_000,
        kind: hermod_proto::ReportedKind::Text { text: text.into() },
    }
}

/// A voice message of `from`, with a recording.
fn recorded(from: &str, audio: &[u8]) -> hermod_proto::ReportedItem {
    hermod_proto::ReportedItem {
        seq: None,
        from: from.into(),
        at: 1_765_400_060,
        kind: hermod_proto::ReportedKind::Voice {
            millis: 4000,
            audio: Some(audio.to_vec()),
            kept_audio: 0,
        },
    }
}

/// A report about the person `about`, with nothing in it yet.
fn report_about(about: &str) -> hermod_proto::NewReport {
    hermod_proto::NewReport {
        route: None,
        id: report_id(),
        about: hermod_proto::ReportAbout::Person {
            address: about.into(),
        },
        category: hermod_proto::ReportCategory::Harassment,
        note: String::new(),
        items: Vec::new(),
        room: None,
        hub: None,
        forward: false,
        forward_with_name: false,
        forward_note: false,
    }
}

/// Sends a report, and waits until the server says it has it.
async fn reported(person: &mut Person, report: hermod_proto::NewReport) -> String {
    let id = report.id.clone();
    person.send(ClientMessage::Report { report }).await;
    let got = person
        .wait(|m| match m {
            ServerMessage::ReportSent { id, .. } => Some(id),
            _ => None,
        })
        .await;
    assert_eq!(got, id);
    id
}

/// Every account on `server` was made two days ago: an account made in
/// the last day sends one report a day.
async fn accounts_are_not_new(server: &Server) {
    let made = hermod_server::history::now() - 2 * 86_400;
    for name in ["Kim", "Sam", "Ana"] {
        server.db.set_account_made(name, made).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_is_passed_on_only_as_its_reporter_allows() {
    use hermod_proto::report::{ANOTHER_MEMBER, THE_REPORTER};
    use hermod_proto::{AdminRequest, NewReport, ReportAbout, ReportedKind};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&all[0], &all[1]);
    accounts_are_not_new(org).await;
    org.db.set_moderator("Sam", true).await.unwrap();
    let (mut kim, _) = Person::member(org, "Kim").await;
    let mut staff = Person::login(org, "Sam", "sam-device").await;
    // A room on the other server, which Kim opened there, and one
    // nobody here ever opened.
    let (mut ana, _) = Person::member(net, "Ana").await;
    let key = RoomKey::random();
    groups::pair(&mut ana, &mut kim, &key).await;

    // This server keeps what that room holds under numbers of its own:
    // its third item is the one the other server numbered 41.
    let followed = hermod_server::db::hub_key(&key.id(), NET);
    let mut own = None;
    for (theirs, data) in [(39, b"a"), (40, b"b"), (41, b"c")] {
        own = org
            .db
            .store_hub_text(&followed, theirs, 1_765_400_000, 0, data)
            .await
            .unwrap();
    }
    assert_eq!(own, Some(3));

    let sam_net = at("sam", NET);
    let kim_org = at("kim", ORG);
    let audio = b"OggS what the reporter's device played".to_vec();
    // What Kim copies out: the person reported, Kim, and a bystander.
    let items = vec![
        said(&sam_net, "the words"),
        said(&kim_org, "stop it"),
        said(&at("ana", ORG), "hey now"),
        recorded(&sam_net, &audio),
    ];
    let report = |about: &str, forward: bool, with_name: bool, with_note: bool| NewReport {
        note: "This has gone on for a week. Kim.".into(),
        items: items.clone(),
        forward,
        forward_with_name: with_name,
        forward_note: with_note,
        ..report_about(about)
    };
    async fn pass(staff: &mut Person, id: &str) -> String {
        staff_asks(staff, AdminRequest::ForwardReport { id: id.into() }).await
    }

    // 1: not to be passed on. 2: passed on, without a name or the note.
    // 3: with both. 4: about someone on this server, in the room the
    // other hosts. 5: about someone here, and nowhere else.
    let mut ids = vec![
        reported(&mut kim, report(&sam_net, false, true, true)).await,
        reported(&mut kim, report(&sam_net, true, false, false)).await,
        reported(&mut kim, report(&sam_net, true, true, true)).await,
    ];
    ids.push(
        reported(
            &mut kim,
            NewReport {
                room: Some(key.id()),
                hub: Some(NET.into()),
                ..report(&at("ana", ORG), true, false, false)
            },
        )
        .await,
    );
    ids.push(reported(&mut kim, report(&at("ana", ORG), true, false, false)).await);
    // A room on a server where nobody here opened it is not believed.
    let unknown = NewReport {
        room: Some(RoomKey::random().id()),
        hub: Some(NET.into()),
        ..report(&sam_net, true, false, false)
    };
    let unknown_id = unknown.id.clone();
    kim.send(ClientMessage::Report { report: unknown }).await;
    assert_eq!(kim.not_taken(&unknown_id).await, "Invalid conversation ID.");

    let kept = org.db.reports(false).await.unwrap();
    assert_eq!(
        kept.iter().map(|k| k.report.id.clone()).collect::<Vec<_>>(),
        ids
    );
    // Asking to be named, or for the note to go, without allowing the
    // report to be passed on means neither.
    let first = &kept[0].report;
    assert!(!first.forward && !first.forward_with_name && !first.forward_note);
    assert_eq!(kept[3].report.hub.as_deref(), Some(NET));

    assert_eq!(
        pass(&mut staff, &ids[0]).await,
        format!(
            "The reporter did not allow report {} to be passed on to {NET}.",
            ids[0]
        )
    );
    assert!(net.db.reports(true).await.unwrap().is_empty());
    assert_eq!(
        pass(&mut staff, &ids[1]).await,
        format!(
            "Passed report {} on to {NET}, without the reporter's name and without their note.",
            ids[1]
        )
    );
    assert_eq!(
        pass(&mut staff, &ids[2]).await,
        format!(
            "Passed report {} on to {NET}, with the reporter's name and with their note.",
            ids[2]
        )
    );
    assert_eq!(
        pass(&mut staff, &ids[3]).await,
        format!(
            "Passed report {} on to {NET}, without the reporter's name and without their note.",
            ids[3]
        )
    );
    assert_eq!(
        pass(&mut staff, &ids[4]).await,
        format!(
            "Report {} is about nobody and no conversation on another server.",
            ids[4]
        )
    );
    // Once only, and not one that is gone.
    assert_eq!(
        pass(&mut staff, &ids[1]).await,
        format!("Report {} was already passed on to {NET}.", ids[1])
    );
    let gone = report_id();
    assert_eq!(
        pass(&mut staff, &gone).await,
        format!("There is no report {gone}.")
    );
    // Only staff pass reports on.
    kim.send(ClientMessage::Admin(AdminRequest::ForwardReport {
        id: ids[1].clone(),
    }))
    .await;
    kim.error().await;

    // What the other server's staff have. Nobody but the person
    // reported is named unless the reporter chose to be: Kim's own
    // lines read "The reporter" and the bystander's "Another member".
    // The note stays behind unless Kim chose to send it. The room is
    // named only where that server hosts it.
    // The other server answers first and keeps a report after.
    settles("the reports did not arrive", || async {
        net.db.reports(false).await.unwrap().len() == 3
    })
    .await;
    let there = net.db.reports(false).await.unwrap();
    assert_eq!(there.len(), 3);
    assert!(there.iter().all(|k| {
        let r = &k.report;
        r.forwarded_by.as_deref() == Some(ORG) && !r.forward && r.hub.is_none()
    }));
    let speakers = |n: usize| -> Vec<String> {
        there[n]
            .report
            .items
            .iter()
            .map(|i| i.from.clone())
            .collect()
    };
    let unnamed = &there[0].report;
    assert_eq!(
        (unnamed.from.as_str(), unnamed.about.name()),
        ("", sam_net.as_str())
    );
    assert_eq!(unnamed.note, "");
    assert_eq!(unnamed.room, None);
    assert_eq!(
        speakers(0),
        [
            sam_net.as_str(),
            THE_REPORTER,
            ANOTHER_MEMBER,
            sam_net.as_str()
        ]
    );
    assert!(
        unnamed.items.iter().all(|i| i.seq.is_none()),
        "numbers in a conversation this server does not host mean nothing here"
    );
    // Nothing in what crossed names Kim or the bystander.
    let crossed = serde_json::to_string(&unnamed.detail(NET, None))
        .unwrap()
        .to_lowercase();
    assert!(!crossed.contains("kim") && !crossed.contains("ana@"));
    // The words and the recording are the ones Kim chose.
    let full = net
        .db
        .report_with_audio(&unnamed.id)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        &full.report.items[0].kind,
        ReportedKind::Text { text } if text == "the words"
    ));
    assert!(matches!(
        &full.report.items[3].kind,
        ReportedKind::Voice { audio: Some(a), .. } if *a == audio
    ));

    let named = &there[1].report;
    assert_eq!(named.from, format!("Kim@{ORG}"));
    assert_eq!(named.note, "This has gone on for a week. Kim.");
    assert_eq!(
        speakers(1),
        [
            sam_net.as_str(),
            kim_org.as_str(),
            ANOTHER_MEMBER,
            sam_net.as_str()
        ]
    );

    // About someone on this server, in a room the other server hosts:
    // everyone but that person is unnamed there too, and the items have
    // the numbers that server gave them, not the ones Kim's server
    // keeps them under.
    let hosted = &there[2].report;
    assert_eq!(
        (hosted.from.as_str(), hosted.room.clone()),
        ("", Some(key.id()))
    );
    assert_eq!(
        hosted.about,
        ReportAbout::Person {
            address: at("ana", ORG)
        }
    );
    assert_eq!(
        speakers(2),
        [
            ANOTHER_MEMBER,
            THE_REPORTER,
            at("ana", ORG).as_str(),
            ANOTHER_MEMBER
        ]
    );
    assert_eq!(hosted.items[0].seq, Some(41));

    // And what this server's staff see of theirs.
    let here = org.db.reports(false).await.unwrap();
    assert_eq!(here[1].report.passed_to.as_deref(), Some(NET));
    assert_eq!(here[0].report.passed_to, None);
    // Passing a report on is recorded with who did it.
    let record = org.db.audit_list(0).await.unwrap();
    assert_eq!(record.len(), 3);
    assert!(record.iter().all(|e| {
        e.admin == format!("Sam@{ORG}") && e.action == "passed on a report about" && e.detail == NET
    }));
    // One that came from another server is not passed on again.
    net.db.set_moderator("Ana", true).await.unwrap();
    let theirs = &there[1].report.id;
    assert_eq!(
        staff_asks(&mut ana, AdminRequest::ForwardReport { id: theirs.clone() }).await,
        format!(
            "Report {theirs} was passed on to this server by {ORG}. It is not passed on again."
        )
    );
}

/// What stays on one server is not told to another in a report that is
/// passed on: the name of a channel on this server only, and the name
/// of a reporter whose account is local to it.
#[tokio::test]
async fn a_report_passed_on_names_no_local_channel_and_no_local_account() {
    use hermod_proto::report::THE_REPORTER;
    use hermod_proto::{AdminRequest, NewReport, Reach};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&all[0], &all[1]);
    accounts_are_not_new(org).await;
    org.db.set_moderator("Sam", true).await.unwrap();
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut staff = Person::login(org, "Sam", "sam-device").await;
    // A channel on example.org only.
    let cellar = RoomKey::for_channel("Cellar", ORG, Reach::Local);
    org.db
        .create_channel(
            "Cellar",
            ORG,
            &public::staff("Cellar", ORG, Reach::Local),
            public::operator(&org.db).await,
            Reach::Local,
        )
        .await
        .unwrap()
        .unwrap();
    // Kim reports someone on example.net for what was said there, and
    // lets the staff pass it on with her name.
    let ana_net = at("ana", NET);
    let id = reported(
        &mut kim,
        NewReport {
            note: "Every day.".into(),
            items: vec![
                said(&ana_net, "the words"),
                said(&at("kim", ORG), "stop it"),
            ],
            room: Some(cellar.id()),
            forward: true,
            forward_with_name: true,
            forward_note: true,
            ..report_about(&ana_net)
        },
    )
    .await;
    // The staff here read where it was said, as the channel is written.
    let kept = org.db.report(&id).await.unwrap().unwrap();
    assert_eq!(kept.report.channel.as_deref(), Some("&Cellar"));
    // Since then the admins made Kim's account local to example.org.
    let kim_id = org.db.find_user("Kim").await.unwrap().unwrap().id;
    org.db.set_local_account(kim_id, true, true).await.unwrap();

    assert_eq!(
        staff_asks(&mut staff, AdminRequest::ForwardReport { id: id.clone() }).await,
        format!("Passed report {id} on to {NET}, without the reporter's name and with their note.")
    );
    // The other server answers first and keeps the report after.
    settles("the report did not arrive", || async {
        net.db.reports(true).await.unwrap().len() == 1
    })
    .await;
    let there = net.db.reports(true).await.unwrap();
    assert_eq!(there.len(), 1);
    let got = &there[0].report;
    assert_eq!((got.channel.as_deref(), got.room.as_deref()), (None, None));
    let from: Vec<&str> = got.items.iter().map(|i| i.from.as_str()).collect();
    assert_eq!(from, [ana_net.as_str(), THE_REPORTER]);
    let all_of_it = format!("{got:?}").to_lowercase();
    assert!(
        !all_of_it.contains("cellar") && !all_of_it.contains("kim"),
        "{all_of_it}"
    );
}

#[tokio::test]
async fn a_report_is_kept_for_the_staff_withdrawn_and_resolved() {
    use hermod_proto::{
        AdminRequest, NewReport, ReportAbout, ReportOutcome, ReportState, ReportedKind,
    };
    let all = servers(&[ORG], |_, _| {}).await;
    let org = &all[0];
    accounts_are_not_new(org).await;
    org.db.set_moderator("Sam", true).await.unwrap();
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut ana = Person::login(org, "Ana", "ana-device").await;
    let mut staff = Person::login(org, "Sam", "sam-device").await;
    let sam_net = at("sam", NET);
    let audio = b"OggS what the reporter's device played".to_vec();
    let report = || NewReport {
        note: "every day".into(),
        items: vec![said(&sam_net, "the words"), recorded(&sam_net, &audio)],
        ..report_about(&sam_net)
    };
    let about = ReportAbout::Person {
        address: sam_net.clone(),
    };

    // What is wrong with a report is said, and nothing is kept.
    for (bad, says) in [
        (
            NewReport {
                id: "7".into(),
                ..report()
            },
            "That report has no valid id.",
        ),
        (
            NewReport {
                about: ReportAbout::Person {
                    address: "sam".into(),
                },
                ..report()
            },
            "Give the full address of the person you are reporting, as name@domain.",
        ),
        (
            NewReport {
                about: ReportAbout::PrivateChannel {
                    room: "nowhere".into(),
                },
                ..report()
            },
            "Invalid conversation ID.",
        ),
        (
            NewReport {
                note: "n".repeat(hermod_proto::MAX_REPORT_NOTE + 1),
                ..report()
            },
            "The note is too long: at most 1,000 characters.",
        ),
        (
            NewReport {
                items: vec![recorded(&sam_net, b"RIFF not an Ogg file")],
                ..report()
            },
            "A recording in the report is not an Ogg Opus file.",
        ),
        (
            NewReport {
                items: vec![said(" ", "the words")],
                ..report()
            },
            "An item in the report does not say who it is from.",
        ),
    ] {
        // A refusal names the report, unless its id is none.
        let id = bad.id.clone();
        kim.send(ClientMessage::Report { report: bad }).await;
        if hermod_proto::report::valid_report_id(&id) {
            assert_eq!(kim.not_taken(&id).await, says);
        } else {
            assert_eq!(kim.error().await, says);
        }
    }
    assert!(org.db.reports(true).await.unwrap().is_empty());

    // Kept once, however often it is sent, and nobody else's report
    // takes its id.
    let first = report();
    let id = reported(&mut kim, first.clone()).await;
    reported(&mut kim, first.clone()).await;
    ana.send(ClientMessage::Report {
        report: first.clone(),
    })
    .await;
    assert_eq!(ana.not_taken(&id).await, "That report has no valid id.");
    let kept = org.db.reports(false).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].report.from, format!("Kim@{ORG}"));

    // The staff's apps get what the reporter chose, without the
    // recording: its size only.
    let seen = staff
        .wait(|m| match m {
            ServerMessage::AdminState { reports, .. } if !reports.is_empty() => Some(reports),
            _ => None,
        })
        .await;
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].id, id);
    assert!(!serde_json::to_string(&seen).unwrap().contains("every day"));
    staff
        .send(ClientMessage::Admin(
            hermod_proto::AdminRequest::CaseDetail { id: id.clone() },
        ))
        .await;
    let detail = staff
        .wait(|m| match m {
            ServerMessage::CaseDetail { detail } => Some(detail),
            _ => None,
        })
        .await;
    assert_eq!(detail.note, "every day");
    let mut text = first.items[0].clone();
    text.seq = None;
    assert_eq!(detail.items[0], text);
    assert!(matches!(
        detail.items[1].kind,
        ReportedKind::Voice {
            audio: None,
            kept_audio,
            ..
        } if kept_audio as usize == audio.len()
    ));

    // The reporter sees their own reports, and only theirs.
    async fn sent(person: &mut Person) -> Vec<hermod_proto::SentReport> {
        person.send(ClientMessage::SentReports).await;
        person
            .wait(|m| match m {
                ServerMessage::SentReports { reports } => Some(reports),
                _ => None,
            })
            .await
    }
    let mine = sent(&mut kim).await;
    assert_eq!(mine.len(), 1);
    assert_eq!(
        (mine[0].id.as_str(), &mine[0].about, mine[0].state),
        (id.as_str(), &about, ReportState::Open)
    );
    assert!(sent(&mut ana).await.is_empty());

    // Only its reporter takes it back, once, and then nothing it held
    // is kept.
    ana.send(ClientMessage::ReportWithdraw { id: id.clone() })
        .await;
    assert_eq!(ana.error().await, "You have no report with that id.");
    kim.send(ClientMessage::ReportWithdraw { id: id.clone() })
        .await;
    kim.wait(|m| (m == ServerMessage::ReportWithdrawn { id: id.clone() }).then_some(()))
        .await;
    kim.send(ClientMessage::ReportWithdraw { id: id.clone() })
        .await;
    assert_eq!(
        kim.error().await,
        "That report is no longer open, so it cannot be taken back."
    );
    let gone = org.db.report_with_audio(&id).await.unwrap().unwrap();
    assert!(!gone.contents);
    assert!(gone.report.note.is_empty() && gone.report.items.is_empty());
    assert_eq!(sent(&mut kim).await[0].state, ReportState::Withdrawn);
    assert_eq!(
        staff_asks(
            &mut staff,
            AdminRequest::ResolveReport {
                id: id.clone(),
                outcome: ReportOutcome::Acted
            }
        )
        .await,
        format!("Report {id} is not open.")
    );

    // A moderator resolves one. Its reporter is told once that the
    // staff looked at it, and never what they did.
    let second = reported(&mut kim, report()).await;
    assert_eq!(
        staff_asks(
            &mut staff,
            AdminRequest::ResolveReport {
                id: second.clone(),
                outcome: ReportOutcome::False
            }
        )
        .await,
        format!("Report {second} is resolved: found false.")
    );
    let told = kim
        .wait(|m| match m {
            ServerMessage::ReportReviewed { id, about } => Some((id, about)),
            _ => None,
        })
        .await;
    assert_eq!(told, (second.clone(), about.clone()));
    let mine = sent(&mut kim).await;
    assert_eq!(
        (mine[0].id.as_str(), mine[0].state),
        (second.as_str(), ReportState::Resolved)
    );
    assert!(
        !serde_json::to_string(&mine).unwrap().contains("false"),
        "the reporter is not told what the staff made of it"
    );
    assert!(org.db.reviewed_untold(None).await.unwrap().is_empty());

    // One resolved while its reporter is away is told at their next
    // login, and not at the one after.
    let third = reported(&mut ana, report()).await;
    drop(ana);
    // Until the server has seen Ana's connection end.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        staff_asks(
            &mut staff,
            AdminRequest::ResolveReport {
                id: third.clone(),
                outcome: ReportOutcome::NoAction
            }
        )
        .await,
        format!("Report {third} is resolved: no action.")
    );
    let mut ana = Person::login(org, "Ana", "ana-device").await;
    let told = ana
        .wait(|m| match m {
            ServerMessage::ReportReviewed { id, .. } => Some(id),
            _ => None,
        })
        .await;
    assert_eq!(told, third);
    drop(ana);
    let mut ana = Person::login(org, "Ana", "ana-device").await;
    assert!(sent(&mut ana).await.len() == 1);
    assert!(
        !ana.account
            .iter()
            .any(|m| matches!(m, ServerMessage::ReportReviewed { .. })),
        "a reporter is told once"
    );

    // A moderator deletes one, with what the server remembered of it.
    assert_eq!(
        staff_asks(&mut staff, AdminRequest::DeleteReport { id: third.clone() }).await,
        format!("Report {third} is deleted.")
    );
    assert!(org.db.report(&third).await.unwrap().is_none());
    assert!(sent(&mut ana).await.is_empty());

    // What the staff did is recorded, with who did it.
    let record: Vec<(String, String, String)> = org
        .db
        .audit_list(0)
        .await
        .unwrap()
        .into_iter()
        .map(|e| (e.admin, e.action, e.detail))
        .collect();
    let by = format!("Sam@{ORG}");
    assert_eq!(
        record,
        [
            (by.clone(), "read a report about".to_string(), String::new()),
            (
                by.clone(),
                "resolved a report about".to_string(),
                "false".to_string()
            ),
            (
                by.clone(),
                "resolved a report about".to_string(),
                "no-action".to_string()
            ),
            (by, "deleted a report about".to_string(), String::new()),
        ]
    );

    // An account whose reports the server no longer takes is told so.
    org.db.set_no_reports("Kim", true).await.unwrap();
    let unwanted = report();
    let unwanted_id = unwanted.id.clone();
    kim.send(ClientMessage::Report { report: unwanted }).await;
    assert_eq!(
        kim.not_taken(&unwanted_id).await,
        "Your server does not take reports from your account."
    );
}

#[tokio::test]
async fn an_account_is_held_to_its_reports() {
    let all = servers(&[ORG], |_, _| {}).await;
    let org = &all[0];
    let sam_net = at("sam", NET);
    const MANY: &str = "You have sent many reports recently. Try again later.";

    // An account made in the last day sends one report a day.
    let mut ana = Person::login(org, "Ana", "ana-device").await;
    reported(&mut ana, report_about(&sam_net)).await;
    let second = report_about(&sam_net);
    let second_id = second.id.clone();
    ana.send(ClientMessage::Report { report: second }).await;
    assert_eq!(ana.not_taken(&second_id).await, MANY);

    // An older one sends five an hour. One sent twice counts once, and
    // one that is refused for what it is does not count.
    org.db
        .set_account_made("Kim", hermod_server::history::now() - 2 * 86_400)
        .await
        .unwrap();
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let first = report_about(&sam_net);
    reported(&mut kim, first.clone()).await;
    reported(&mut kim, first).await;
    kim.send(ClientMessage::Report {
        report: hermod_proto::NewReport {
            id: "7".into(),
            ..report_about(&sam_net)
        },
    })
    .await;
    kim.error().await;
    for _ in 0..4 {
        reported(&mut kim, report_about(&sam_net)).await;
    }
    let sixth = report_about(&sam_net);
    let sixth_id = sixth.id.clone();
    kim.send(ClientMessage::Report { report: sixth }).await;
    assert_eq!(kim.not_taken(&sixth_id).await, MANY);
    // Each of Kim's later reports about Sam was added to her first, and
    // still counted toward what she may send.
    assert_eq!(org.db.reports(false).await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_second_report_within_a_day_adds_to_the_first() {
    use hermod_proto::{NewReport, ReportedItem, ReportedKind};
    let all = servers(&[ORG], |_, _| {}).await;
    let org = &all[0];
    accounts_are_not_new(org).await;
    let ana = at("ana", ORG);
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut sam = Person::login(org, "Sam", "sam-device").await;
    let room = Some(RoomKey::random().id());
    let words = |text: &str, at: i64| ReportedItem {
        at,
        ..said(&ana, text)
    };
    let report =
        |about: &str, note: &str, items: Vec<ReportedItem>, room: &Option<String>| NewReport {
            note: note.into(),
            items,
            room: room.clone(),
            ..report_about(about)
        };
    // Sends a report and returns its id and the id it was added to.
    async fn sent(person: &mut Person, report: NewReport) -> (String, Option<String>) {
        person.send(ClientMessage::Report { report }).await;
        person
            .wait(|m| match m {
                ServerMessage::ReportSent { id, added_to } => Some((id, added_to)),
                _ => None,
            })
            .await
    }
    let whole =
        |id: String| async move { org.db.report_with_audio(&id).await.unwrap().unwrap().report };

    let first = report(&ana, "rude", vec![words("get lost", 1_765_400_000)], &room);
    let (first_id, added) = sent(&mut kim, first).await;
    assert_eq!(added, None);

    // The next one about Ana adds its new items and its note. The item
    // the first had already is not added twice, and its recording goes
    // in beside the others.
    let second = report(
        &ana.to_uppercase(),
        "and again today",
        vec![
            words("get lost", 1_765_400_000),
            words("you will regret it", 1_765_400_030),
            recorded(&ana, b"OggS and more"),
        ],
        &room,
    );
    let (second_id, added) = sent(&mut kim, second.clone()).await;
    assert_ne!(second_id, first_id);
    assert_eq!(added.as_deref(), Some(first_id.as_str()));
    assert_eq!(org.db.reports(true).await.unwrap().len(), 1);
    let kept = whole(first_id.clone()).await;
    assert_eq!(kept.note, "rude\nand again today");
    assert_eq!(kept.items.len(), 3);
    assert!(matches!(
        &kept.items[2].kind,
        ReportedKind::Voice { audio: Some(audio), .. } if audio == b"OggS and more"
    ));
    // Its reporter has one report to take back, the first.
    kim.send(ClientMessage::SentReports).await;
    let mine = kim
        .wait(|m| match m {
            ServerMessage::SentReports { reports } => Some(reports),
            _ => None,
        })
        .await;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].id, first_id);

    // Sent again, as an app does when it got no answer: nothing is
    // added twice.
    let (_, added) = sent(&mut kim, second).await;
    assert_eq!(added.as_deref(), Some(first_id.as_str()));
    let kept = whole(first_id.clone()).await;
    assert_eq!(kept.note, "rude\nand again today");
    assert_eq!(kept.items.len(), 3);

    // Not added: a report about someone else, one from another
    // conversation, one from another reporter, and one whose note
    // would not fit.
    let other = at("bo", ORG);
    let (_, added) = sent(&mut kim, report(&other, "", Vec::new(), &room)).await;
    assert_eq!(added, None);
    let (_, added) = sent(&mut kim, report(&ana, "", Vec::new(), &None)).await;
    assert_eq!(added, None);
    let (sam_first, added) = sent(&mut sam, report(&ana, "me too", Vec::new(), &room)).await;
    assert_eq!(added, None);
    let long = "n".repeat(hermod_proto::MAX_REPORT_NOTE);
    let (sam_long, added) = sent(&mut sam, report(&ana, &long, Vec::new(), &room)).await;
    assert_eq!(added, None, "a note that does not fit makes a new report");
    assert_eq!(org.db.reports(true).await.unwrap().len(), 5);
    assert_eq!(whole(sam_first.clone()).await.note, "me too");

    // Nor to a report that is no longer open: the next one is new.
    for id in [&sam_first, &sam_long] {
        assert!(
            org.db
                .resolve_report(
                    id,
                    hermod_proto::ReportOutcome::NoAction,
                    "operator",
                    hermod_server::history::now(),
                )
                .await
                .unwrap()
        );
    }
    let again = report(&ana, "", vec![words("still at it", 1_765_400_500)], &room);
    let (sam_third, added) = sent(&mut sam, again).await;
    assert_eq!(added, None);

    // Nor to one from more than a day ago.
    org.db
        .set_report_time(&sam_third, hermod_server::history::now() - 86_401)
        .await
        .unwrap();
    let later = report(&ana, "", vec![words("a day later", 1_765_500_000)], &room);
    let (_, added) = sent(&mut sam, later).await;
    assert_eq!(added, None);
    assert_eq!(whole(sam_third).await.items.len(), 1);
}

// --- the voice link on a network that loses packets ---------------------------

/// What a relay does with the packets going one way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Packets {
    Pass,
    /// Dropped, as a network loses them.
    Lose,
    /// Kept back until [`Relay::release`], as a network delays them.
    Hold,
}

/// A UDP relay in front of a server's QUIC port: every packet between a
/// follower and the hub goes through it, and it loses or holds back
/// what the test says.
struct Relay {
    port: u16,
    /// From the follower to the hub.
    up: std::sync::Arc<parking_lot::Mutex<Packets>>,
    /// From the hub to the follower.
    down: std::sync::Arc<parking_lot::Mutex<Packets>>,
    release: std::sync::Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Relay {
    async fn to(hub: std::net::SocketAddr) -> Relay {
        use tokio::net::UdpSocket;
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        back.connect(hub).await.unwrap();
        let port = front.local_addr().unwrap().port();
        let up = std::sync::Arc::new(parking_lot::Mutex::new(Packets::Pass));
        let down = std::sync::Arc::new(parking_lot::Mutex::new(Packets::Pass));
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let task = tokio::spawn({
            let (up, down, release) = (up.clone(), down.clone(), release.clone());
            async move {
                let mut follower = None;
                let (mut from_follower, mut from_hub) = (vec![0u8; 65536], vec![0u8; 65536]);
                let mut held_up: Vec<Vec<u8>> = Vec::new();
                let mut held_down: Vec<Vec<u8>> = Vec::new();
                loop {
                    tokio::select! {
                        got = front.recv_from(&mut from_follower) => {
                            let Ok((n, from)) = got else { continue };
                            follower = Some(from);
                            let packet = &from_follower[..n];
                            let how = *up.lock();
                            match how {
                                Packets::Pass => { let _ = back.send(packet).await; }
                                Packets::Lose => {}
                                Packets::Hold => held_up.push(packet.to_vec()),
                            }
                        }
                        got = back.recv(&mut from_hub) => {
                            let (Ok(n), Some(follower)) = (got, follower) else { continue };
                            let packet = &from_hub[..n];
                            let how = *down.lock();
                            match how {
                                Packets::Pass => { let _ = front.send_to(packet, follower).await; }
                                Packets::Lose => {}
                                Packets::Hold => held_down.push(packet.to_vec()),
                            }
                        }
                        _ = release.notified() => {
                            for packet in held_up.drain(..) {
                                let _ = back.send(&packet).await;
                            }
                            if let Some(follower) = follower {
                                for packet in held_down.drain(..) {
                                    let _ = front.send_to(&packet, follower).await;
                                }
                            }
                        }
                    }
                }
            }
        });
        Relay {
            port,
            up,
            down,
            release,
            task,
        }
    }

    /// Lets the packets held back go on, late.
    fn release(&self) {
        self.release.notify_one();
    }
}

/// The hub and a follower, with a [`Relay`] between the follower and
/// the hub's QUIC port: the follower reads the hub's discovery document
/// from a copy that names the relay's port.
async fn servers_with_a_relay() -> (Vec<Server>, Relay) {
    let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front_base = format!("http://{}", front.local_addr().unwrap());
    let all = servers(&[ORG, NET], |domain, federation| {
        if domain == NET {
            federation.test_peers.insert(ORG.into(), front_base.clone());
        }
    })
    .await;
    let at = all[0].url.replace("ws://", "http://").replace("/ws", "");
    let text = reqwest::get(format!("{at}/.well-known/hermod"))
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mut document: serde_json::Value = serde_json::from_slice(&text).unwrap();
    let port = document["federation"]["quic"]["port"].as_u64().unwrap();
    let relay = Relay::to(format!("127.0.0.1:{port}").parse().unwrap()).await;
    document["federation"]["quic"]["port"] = relay.port.into();
    let app = axum::Router::new().route(
        "/.well-known/hermod",
        axum::routing::get(move || {
            let document = document.clone();
            async move { axum::Json(document) }
        }),
    );
    tokio::spawn(async move { axum::serve(front, app).await });
    (all, relay)
}

/// The numbers of the audio frames that came, in the order they came.
fn heard_seqs(person: &mut Person) -> Vec<u32> {
    person
        .audio
        .drain(..)
        .map(|frame| AudioDown::decode(&frame).unwrap().seq)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_packet_does_not_hold_up_the_audio_behind_it() {
    let (all, relay) = servers_with_a_relay().await;
    let key = RoomKey::random();
    let (mut kim, _) = Person::member(&all[0], "Kim").await;
    let (mut sam, _) = Person::member(&all[1], "Sam").await;
    groups::pair(&mut kim, &mut sam, &key).await;

    // Sam talks from the follower. Each frame is a datagram of its
    // own, and Kim, on the hub, hears each as it comes.
    sam.talk(&key, b"sam's note", b"sam's token").await;
    let (stream, _) = kim.started().await;
    for seq in 0..3 {
        sam.frames(seq..seq + 1, 1).await;
        kim.hears_frames(stream, seq..seq + 1, 1).await;
    }
    // The network loses the packet with the next frame.
    *relay.up.lock() = Packets::Lose;
    sam.frames(3..4, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    *relay.up.lock() = Packets::Pass;
    // The frames behind it arrive at once, each as it is sent. Nothing
    // waits for the lost one, and it is never sent again.
    for seq in 4..8 {
        let sent = std::time::Instant::now();
        sam.frames(seq..seq + 1, 1).await;
        kim.hears_frames(stream, seq..seq + 1, 1).await;
        assert!(
            sent.elapsed() < Duration::from_secs(1),
            "frame {seq} took {:?}",
            sent.elapsed()
        );
    }
    while kim.pull(Duration::from_millis(500)).await {}
    assert_eq!(heard_seqs(&mut kim), Vec::<u32>::new());
    sam.ask(RoomRequest::TalkEnd).await;
    kim.ended().await;
    for person in [&mut kim, &mut sam] {
        while person.pull(Duration::from_millis(200)).await {}
        person.room.clear();
    }

    // The other way: Kim talks on the hub, and the network holds back
    // one packet on its way to the follower.
    kim.talk(&key, b"kim's note", b"kim's token").await;
    let (stream, _) = sam.started().await;
    for seq in 0..3 {
        kim.frames(seq..seq + 1, 2).await;
        sam.hears_frames(stream, seq..seq + 1, 2).await;
    }
    *relay.down.lock() = Packets::Hold;
    kim.frames(3..4, 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    *relay.down.lock() = Packets::Pass;
    // What was sent after it is heard while it is still missing.
    for seq in 4..7 {
        kim.frames(seq..seq + 1, 2).await;
        sam.hears_frames(stream, seq..seq + 1, 2).await;
    }
    // It arrives late, and is passed on as it comes: the apps put
    // frames in order, or drop one that is too late to play.
    relay.release();
    sam.hears_frames(stream, 3..4, 2).await;
    kim.ask(RoomRequest::TalkEnd).await;
    sam.ended().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_talks_across_servers_without_a_voice_link() {
    // The hub takes no QUIC: its discovery document names no port.
    let listeners = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let bases: Vec<String> = listeners
        .iter()
        .map(|l| format!("http://{}", l.local_addr().unwrap()))
        .collect();
    let mut all = Vec::new();
    for (n, listener) in listeners.into_iter().enumerate() {
        let (domain, other) = [(ORG, NET), (NET, ORG)][n];
        let mut federation = FederationSection {
            enabled: true,
            endpoint: Some(format!("{}/s2s/1", bases[n])),
            test_peers: [(other.to_string(), bases[1 - n].clone())].into(),
            ..FederationSection::default()
        };
        federation.limits.new_peer_percent = 100;
        let config = Config {
            domain: domain.into(),
            session_check: Duration::from_millis(50),
            quic: (domain == NET).then(|| hermod_server::QuicConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                host: None,
                cert: None,
                key: None,
            }),
            federation,
            // Its owners opened public channels to everyone.
            channels: hermod_proto::ChannelRules {
                public: hermod_proto::ChannelMakers::Everyone,
                ..Default::default()
            },
            ..Config::default()
        };
        let db = Db::open_in_memory().await.unwrap();
        for name in ["Kim", "Sam", "Ana"] {
            db.create_user(name, PASSWORD).await.unwrap();
        }
        let url = format!("ws://{}/ws", listener.local_addr().unwrap());
        let task = tokio::spawn({
            let (config, db) = (config.clone(), db.clone());
            async move {
                serve_with(listener, config, db, None).await.unwrap();
            }
        });
        all.push(Server {
            domain,
            url,
            db,
            config,
            task,
        });
    }
    let key = RoomKey::random();
    let (mut kim, _) = Person::member(&all[0], "Kim").await;
    let (mut sam, _) = Person::member(&all[1], "Sam").await;
    groups::pair(&mut kim, &mut sam, &key).await;

    sam.say(&key, 2, b"sealed text", b"token").await;
    assert_eq!(kim.hears().await.1, b"sealed text");

    // Sam is refused the floor, and told why, at once.
    let asked = std::time::Instant::now();
    sam.ask(RoomRequest::TalkStart {
        room: key.id(),
        note: b"note".to_vec(),
        quality: hermod_proto::moderation::VoiceQuality::High,
        admin: None,
        owner: None,
    })
    .await;
    assert_eq!(
        refused(&mut sam).await,
        format!("Cannot talk: the voice link to {ORG} is not open.")
    );
    assert!(asked.elapsed() < Duration::from_secs(1));
    // Kim, on the hub, may talk: Sam's server is told, so its people
    // know and are woken, and no audio crosses. Nothing of it goes on
    // the live link, which would close for it.
    let own = kim.talk(&key, b"kim's note", b"kim's token").await;
    sam.started().await;
    kim.frames(0..5, 1).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    kim.ask(RoomRequest::TalkEnd).await;
    sam.ended().await;
    let _ = own;
    while sam.pull(Duration::from_millis(300)).await {}
    assert!(sam.audio.is_empty(), "audio crossed without a voice link");
    // The live link is still up: text crosses as before.
    kim.say(&key, 2, b"more text", b"token 2").await;
    assert_eq!(sam.hears().await.1, b"more text");
}

/// Waits until `check` holds, for a few seconds.
async fn settles<F: std::future::Future<Output = bool>>(what: &str, check: impl Fn() -> F) {
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what}");
}

/// Whether a device gets into the room: opened, or banned or refused.
async fn gets_in(person: &mut Person, key: &RoomKey) -> Result<(), String> {
    person.ask_open(key, Some(ORG)).await;
    loop {
        match person.event().await {
            RoomEvent::Opened { .. } => return Ok(()),
            RoomEvent::Banned { .. } => return Err("banned".into()),
            RoomEvent::Error { message, .. } => return Err(message),
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_takes_people_only_from_the_servers_on_its_list() {
    use hermod_proto::moderation::{Admin, Level, NextRoster, Policy};
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, sam_secret) = Person::member(&all[1], "Sam").await;
    let mut eve = Person::login(&all[2], "Ana", "ana-device").await;
    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    // Kim owns the channel on her server. Sam, on another, is an admin.
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![
        Admin {
            address: kim.address.clone(),
            key: kim_secret.identity_key(),
            level: Level::Owner,
        },
        Admin {
            address: sam.address.clone(),
            key: sam_secret.identity_key(),
            level: Level::Admin,
        },
    ]));
    let rules = |version: u64, servers: &[&str]| Policy {
        room: room.clone(),
        version,
        roster: 1,
        servers: servers.iter().map(|s| s.to_string()).collect(),
        ..Policy::default()
    };
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    kim.start(&key).await;

    sam.open(&key, Some(ORG)).await;
    eve.open(&key, Some(ORG)).await;
    kim.say(&key, 1, b"one", b"t1").await;
    for person in [&mut sam, &mut eve] {
        person.hears().await;
    }
    let kept = |n: usize| {
        let db = all[n].db.clone();
        let room = room.clone();
        move || {
            let (db, room) = (db.clone(), room.clone());
            async move { db.hub_items(&room, ORG).await.unwrap() }
        }
    };
    let followers = || async { all[0].db.room_followers(&room).await.unwrap() };
    assert_eq!(followers().await, vec![EDU.to_string(), NET.to_string()]);
    let changed = |e: RoomEvent| matches!(e, RoomEvent::ChannelChanged { .. }).then_some(());

    // A list names domains, and the channel's own server among them.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: kim_secret.sign_policy(&rules(1, &[ORG, "not a domain"])),
    })
    .await;
    assert!(refused(&mut kim).await.contains("64 domains"));
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: kim_secret.sign_policy(&rules(1, &[NET])),
    })
    .await;
    assert!(
        refused(&mut kim)
            .await
            .contains("the server the channel is on")
    );
    // An admin's list does not leave out the server of an owner.
    sam.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: sam_secret.sign_policy(&rules(1, &[NET])),
    })
    .await;
    assert!(refused(&mut sam).await.contains("keep out someone"));

    // Two servers on the list: the third server's people are put out,
    // after the rules that say so, and are not let back in.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: kim_secret.sign_policy(&rules(1, &[ORG, NET])),
    })
    .await;
    eve.find(changed).await;
    eve.find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
        .await;
    assert_eq!(gets_in(&mut eve, &key).await, Err("banned".into()));
    // Her server follows the room no more, and deleted what it kept.
    settles("the server left out still follows the room", || async {
        followers().await == vec![NET.to_string()]
    })
    .await;
    let at_edu = kept(2);
    settles("the server left out kept the room", || async {
        at_edu().await == 0
    })
    .await;
    // What is said from then on goes to the listed server alone.
    sam.find(changed).await;
    kim.say(&key, 1, b"two", b"t2").await;
    assert_eq!(sam.hears().await.1, b"two");
    let at_net = kept(1);
    settles("the listed server did not get the message", || async {
        at_net().await == 2
    })
    .await;
    // The note that put her server out may still be on its way.
    settles("something waits for the server left out", || async {
        all[0].db.deliveries_waiting(EDU).await.unwrap().0 == 0
    })
    .await;
    assert_eq!(at_edu().await, 0);
    // Nor does her server find the channel by its name.
    eve.ask(RoomRequest::ChannelFind {
        reach: None,
        name: channel_at("lobby", ORG),
    })
    .await;
    assert_eq!(
        eve.find(|e| match e {
            RoomEvent::Channel { name, problem, .. } => Some((name, problem)),
            _ => None,
        })
        .await,
        (None, None)
    );

    // With no list, any server again.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: kim_secret.sign_policy(&rules(2, &[])),
    })
    .await;
    sam.find(changed).await;
    assert_eq!(gets_in(&mut eve, &key).await, Ok(()));

    // The operator's own list, set from the command line while the
    // server runs: only Eve's server from now on. Sam is put out and
    // told why when he comes back. Kim, on the channel's server, is
    // not held to the list.
    assert!(all[0].db.allow_channel_server(&room, EDU).await.unwrap());
    sam.find(|e| matches!(e, RoomEvent::Kicked { .. }).then_some(()))
        .await;
    assert_eq!(
        gets_in(&mut sam, &key).await,
        Err("This channel does not take people from your server.".into())
    );
    settles(
        "the server off the operator's list still follows",
        || async { followers().await == vec![EDU.to_string()] },
    )
    .await;
    settles(
        "the server off the operator's list kept the room",
        || async { at_net().await == 0 },
    )
    .await;
    kim.say(&key, 1, b"three", b"t3").await;
    assert_eq!(eve.hears().await.1, b"three");
    assert_eq!(all[0].db.deliveries_waiting(NET).await.unwrap().0, 0);

    // The list deleted, he is let in again.
    assert_eq!(
        all[0].db.remove_channel_server(&room, None).await.unwrap(),
        1
    );
    let mut tries = 0;
    while gets_in(&mut sam, &key).await.is_err() {
        tries += 1;
        assert!(tries < 200, "the list still holds");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Whether a device gets into the room: opened, or kept out by a
/// server's staff, banned or refused.
async fn let_in(person: &mut Person, key: &RoomKey, hub: Option<&str>) -> Result<(), String> {
    person.ask_open(key, hub).await;
    loop {
        match person.event().await {
            RoomEvent::Opened { .. } => return Ok(()),
            RoomEvent::Restricted { server, .. } => return Err(format!("kept out by {server}")),
            RoomEvent::ChannelSuspended { server, .. } => {
                return Err(format!("suspended by {server}"));
            }
            RoomEvent::Banned { .. } => return Err("banned".into()),
            RoomEvent::Error { message, .. } => return Err(message),
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_kept_out_of_public_channels_is_kept_out_across_servers() {
    use hermod_proto::AdminRequest;
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, _) = Person::member(&all[1], "Sam").await;
    let mut eve = Person::login(&all[2], "Ana", "ana-device").await;
    // Staff on the server that hosts the channel, and on Sam's own.
    all[0].db.set_moderator("Ana", true).await.unwrap();
    let mut org_staff = Person::login(&all[0], "Ana", "staff-device").await;
    all[1].db.set_moderator("Kim", true).await.unwrap();
    let mut net_staff = Person::login(&all[1], "Kim", "staff-device").await;

    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    kim.start(&key).await;

    sam.open(&key, Some(ORG)).await;
    eve.open(&key, Some(ORG)).await;
    // A conversation the same server hosts, which is not a channel.
    let talk = RoomKey::random();
    groups::pair(&mut kim, &mut sam, &talk).await;

    // The staff of the server that hosts the channel keep Sam, of
    // another server, out of its public channels. He is put out, and
    // told whose staff did it.
    let restrict = |name: &str| AdminRequest::Restrict {
        name: name.into(),
        reason: String::new(),
        report: None,
    };
    let unrestrict = |name: &str| AdminRequest::Unrestrict { name: name.into() };
    let sam_address = format!("sam@{NET}");
    let done = staff_asks(
        &mut org_staff,
        restrict(&format!("Sam@{}", NET.to_uppercase())),
    )
    .await;
    assert_eq!(
        done,
        format!(
            "{sam_address} is kept out of the public channels of {ORG} until you let them back in."
        )
    );
    let out = sam
        .find(|e| match e {
            RoomEvent::Restricted { room, server } => Some((room, server)),
            _ => None,
        })
        .await;
    assert_eq!(out, (room.clone(), ORG.to_string()));
    assert_eq!(
        let_in(&mut sam, &key, Some(ORG)).await,
        Err(format!("kept out by {ORG}"))
    );
    // Nobody else is: the channel goes on for the third server, and
    // Sam's conversation there is untouched.
    kim.say(&key, 1, b"one", b"t1").await;
    assert_eq!(kim.hears().await.1, b"one");
    assert_eq!(eve.hears().await.1, b"one");
    kim.say(&talk, 2, b"two", b"t2").await;
    assert_eq!(kim.hears().await.1, b"two");
    assert_eq!(sam.hears().await.1, b"two");
    // An account of the hub's own with the same name is not meant.
    assert!(
        !all[0]
            .db
            .find_user("Sam")
            .await
            .unwrap()
            .unwrap()
            .restricted
    );
    // What only an account of this server can get.
    for request in [
        AdminRequest::Warn {
            name: sam_address.clone(),
            text: "Stop.".into(),
            report: None,
        },
        AdminRequest::Suspend {
            name: sam_address.clone(),
            seconds: 3600,
            reason: String::new(),
            report: None,
        },
    ] {
        // Suspending needs an admin: the refusal for a moderator comes
        // first, and says nothing about the account.
        let said = staff_asks(&mut org_staff, request).await;
        assert!(
            said.contains("another server") || said.contains("Only server Admins"),
            "{said}"
        );
    }
    let done = staff_asks(&mut org_staff, unrestrict(&sam_address)).await;
    assert_eq!(
        done,
        format!("{sam_address} can open the public channels of {ORG} again.")
    );
    assert_eq!(let_in(&mut sam, &key, Some(ORG)).await, Ok(()));

    // Sam's own server's staff keep him out of public channels: he is
    // put out of the one another server hosts, and it is his own
    // server he is told of.
    let done = staff_asks(&mut net_staff, restrict("Sam")).await;
    assert!(
        done.starts_with("Sam is kept out of public channels"),
        "{done}"
    );
    let out = sam
        .find(|e| match e {
            RoomEvent::Restricted { room, server } => Some((room, server)),
            _ => None,
        })
        .await;
    assert_eq!(out, (room.clone(), NET.to_string()));
    // The hub sees him leave, and is not told why.
    kim.find(|e| matches!(e, RoomEvent::Left { room: left, .. } if *left == room).then_some(()))
        .await;
    assert_eq!(
        let_in(&mut sam, &key, Some(ORG)).await,
        Err(format!("kept out by {NET}"))
    );
    // His conversation on the other server still opens.
    sam.ask(RoomRequest::Leave { room: talk.id() }).await;
    sam.rebind(&talk).await;
    assert_eq!(let_in(&mut sam, &talk, Some(ORG)).await, Ok(()));
    let done = staff_asks(&mut net_staff, unrestrict("Sam")).await;
    assert_eq!(done, "Sam can open public channels again.");
    assert_eq!(let_in(&mut sam, &key, Some(ORG)).await, Ok(()));
}

#[tokio::test]
async fn a_hub_does_not_speak_for_another_servers_staff() {
    use hermod_proto::moderation::{Admin, ChannelState, Level, NextRoster, Policy};
    let (base, mut links, _voices) = hostile_hub().await;
    let all = servers(&[NET], |_, federation| {
        federation.test_peers.insert(EDU.into(), base.clone());
    })
    .await;
    let mut sam = Person::login(&all[0], "Sam", "sam-device").await;
    let owner = AccountSecret::generate();
    // A channel as its owner signed it: public, or invite-only.
    let channel = |room: &str, private: bool| {
        let roster = owner.sign_roster(&NextRoster::first(room).roster(vec![Admin {
            address: at("owner", EDU),
            key: owner.identity_key(),
            level: Level::Owner,
        }]));
        let rules = private.then(|| {
            owner.sign_policy(&Policy {
                room: room.to_string(),
                version: 1,
                roster: 1,
                private: true,
                ..Policy::default()
            })
        });
        ChannelState::start_with(room, roster, rules, private).unwrap()
    };
    let opened = |conn: u64, room: &str, channel: ChannelState| LinkFrame::Events {
        to: vec![conn],
        event: RoomEvent::Opened {
            room: room.to_string(),
            sub: 1,
            exists: true,
            others: Vec::new(),
            talk_limit: 60,
            quality: hermod_proto::moderation::VoiceQuality::High,
            packet_ms: hermod_proto::moderation::PacketLength::Ms10,
            channel: Some(channel),
            retention: hermod_proto::Retention::ANY,
            last: 0,
            ticket: None,
            accept: None,
        },
    };

    // Sam's own server keeps him out of public channels. An
    // invite-only channel is not one: he is let in.
    assert!(all[0].db.set_restricted("Sam", true).await.unwrap());
    let private = RoomKey::random();
    sam.ask_open(&private, Some(EDU)).await;
    let mut hub = tokio::time::timeout(WAIT, links.recv())
        .await
        .expect("no link was opened")
        .unwrap();
    let Some(LinkFrame::Conn { conn, .. }) = hub_hears(&mut hub).await else {
        panic!("no connection was named");
    };
    let asked_to_open = |frame: Option<LinkFrame>| {
        assert!(
            matches!(
                frame,
                Some(LinkFrame::Request {
                    request: RoomRequest::Open { .. },
                    ..
                })
            ),
            "the hub was not asked to open the room"
        )
    };
    asked_to_open(hub_hears(&mut hub).await);
    hub_says(
        &mut hub,
        &opened(conn, &private.id(), channel(&private.id(), true)),
    )
    .await;
    sam.find(|e| {
        matches!(e, RoomEvent::Opened { room, .. } if *room == private.id()).then_some(())
    })
    .await;
    let kept_out = |e: RoomEvent| match e {
        RoomEvent::Restricted { room, server } => Some((room, server)),
        _ => None,
    };

    // The hub says another server's staff keep Sam out of a room.
    // Whatever it names, Sam is told it was the hub's own.
    let key = RoomKey::random();
    sam.ask_open(&key, Some(EDU)).await;
    asked_to_open(hub_hears(&mut hub).await);
    hub_says(
        &mut hub,
        &LinkFrame::Events {
            to: vec![conn],
            event: RoomEvent::Restricted {
                room: key.id(),
                server: NET.into(),
            },
        },
    )
    .await;
    assert_eq!(sam.find(kept_out).await, (key.id(), EDU.to_string()));
    // The room is not his: nothing of it is asked of the hub for him.
    sam.ask(RoomRequest::History {
        room: key.id(),
        after: 0,
        limit: 50,
    })
    .await;
    refused(&mut sam).await;

    // A hub that lets him into a public channel is not followed: his
    // own server leaves it for him, and says it was its own staff.
    let public = RoomKey::for_channel("Lobby", EDU, hermod_proto::Reach::Federated);
    sam.ask_open(&public, Some(EDU)).await;
    asked_to_open(hub_hears(&mut hub).await);
    hub_says(
        &mut hub,
        &opened(conn, &public.id(), channel(&public.id(), false)),
    )
    .await;
    assert_eq!(sam.find(kept_out).await, (public.id(), NET.to_string()));
    match hub_hears(&mut hub).await {
        Some(LinkFrame::Request {
            conn: left_conn,
            request: RoomRequest::Leave { room: left },
        }) => assert_eq!((left_conn, left), (conn, public.id())),
        other => panic!("unexpected {other:?}"),
    }
    // Even a valid policy claiming this is private cannot change
    // the derivation that Sam's device proved on the open.
    let garden = RoomKey::for_channel("Garden", EDU, hermod_proto::Reach::Federated);
    sam.ask_open(&garden, Some(EDU)).await;
    asked_to_open(hub_hears(&mut hub).await);
    hub_says(
        &mut hub,
        &opened(conn, &garden.id(), channel(&garden.id(), true)),
    )
    .await;
    assert_eq!(sam.find(kept_out).await, (garden.id(), NET.to_string()));
    assert!(matches!(hub_hears(&mut hub).await,Some(LinkFrame::Request{
        conn:left,request:RoomRequest::Leave{room}
    }) if conn==left && room==garden.id()));
}

/// Waits to be told the channel in `room` is suspended by `server`'s
/// staff.
async fn told_suspended(person: &mut Person, room: &str, server: &str) {
    let out = person
        .find(|e| match e {
            RoomEvent::ChannelSuspended { room, server } => Some((room, server)),
            _ => None,
        })
        .await;
    assert_eq!(out, (room.to_string(), server.to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_channel_opens_for_nobody_on_any_server() {
    use hermod_proto::AdminRequest;
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, _) = Person::member(&all[1], "Sam").await;

    all[0].db.set_moderator("Ana", true).await.unwrap();
    let mut staff = Person::login(&all[0], "Ana", "staff-device").await;

    // An invite-only channel: its server knows it by its room alone.
    let key = RoomKey::random();
    let room = key.id();
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: key.auth_key(),
        federated: true,
        room: room.clone(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    kim.make_ticket_as(&key, &kim_secret).await;
    kim.start(&key).await;

    sam.open(&key, Some(ORG)).await;
    // A conversation the same server hosts, which is not a channel.
    let talk = RoomKey::random();
    groups::pair(&mut kim, &mut sam, &talk).await;

    // Only the host can use the case, bound to Kim's signed roster.
    let case = reported(
        &mut kim,
        hermod_proto::NewReport {
            about: hermod_proto::ReportAbout::PrivateChannel { room: room.clone() },
            room: Some(room.clone()),
            note: "Please review".into(),
            ..report_about("sam@example.org")
        },
    )
    .await;
    let change = |revision, change| AdminRequest::ReportChannelAction {
        id: case.clone(),
        revision,
        operation: report_id(),
        change,
    };
    staff
        .send(ClientMessage::Admin(AdminRequest::CaseDetail {
            id: case.clone(),
        }))
        .await;
    let detail = staff
        .wait(|m| match m {
            ServerMessage::CaseDetail { detail } => Some(detail),
            _ => None,
        })
        .await;
    assert!(!serde_json::to_string(&detail).unwrap().contains(&room));
    let revision = detail.revision.unwrap();
    let suspend = change(
        revision,
        hermod_proto::ChannelAction::Suspend {
            reason: String::new(),
        },
    );
    assert_eq!(
        staff_asks(&mut staff, suspend).await,
        "Channel suspended. Nobody can open it until the suspension is lifted."
    );
    staff
        .send(ClientMessage::Admin(AdminRequest::CaseDetail {
            id: case.clone(),
        }))
        .await;
    let detail = staff
        .wait(|m| match m {
            ServerMessage::CaseDetail { detail } => Some(detail),
            _ => None,
        })
        .await;
    assert_eq!(detail.revision, Some(revision + 1));
    assert_eq!(detail.suspensions.len(), 1);
    let lift = || {
        change(
            revision + 1,
            hermod_proto::ChannelAction::Lift {
                hold: detail.suspensions[0].hold,
            },
        )
    };
    told_suspended(&mut kim, &room, ORG).await;
    told_suspended(&mut sam, &room, ORG).await;
    // It opens for nobody, from its own server or over a link.
    let suspended = Err(format!("suspended by {ORG}"));
    assert_eq!(let_in(&mut kim, &key, None).await, suspended);
    assert_eq!(let_in(&mut sam, &key, Some(ORG)).await, suspended);
    // The staff of the member's server cannot lift it: the channel is
    // not theirs.
    all[1].db.set_moderator("Kim", true).await.unwrap();
    let mut net_staff = Person::login(&all[1], "Kim", "staff-device").await;
    assert_eq!(
        staff_asks(&mut net_staff, lift()).await,
        "That channel action is unavailable."
    );
    assert_eq!(let_in(&mut sam, &key, Some(ORG)).await, suspended);
    // The conversation the same server hosts goes on.
    kim.say(&talk, 2, b"two", b"t2").await;
    assert_eq!(sam.hears().await.1, b"two");

    // Lifted: it opens again on both servers, and goes on as it was.
    assert_eq!(
        staff_asks(&mut staff, lift()).await,
        "The channel can be opened again."
    );
    assert_eq!(let_in(&mut kim, &key, None).await, Ok(()));
    assert_eq!(let_in(&mut sam, &key, Some(ORG)).await, Ok(()));
    // Suspension drops the previous proof, even for the owner.
    kim.rebind(&key).await;
    kim.say(&key, 1, b"three", b"t3").await;
    assert_eq!(kim.hears().await.1, b"three");
    assert_eq!(sam.hears().await.1, b"three");

    assert_eq!(
        staff_asks(&mut staff, lift()).await,
        "That channel action is unavailable."
    );
    assert!(
        all[0]
            .db
            .server_channels(|_| panic!("a private channel was counted"))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        all[1]
            .db
            .server_channels(|_| panic!("a remote room was counted"))
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
fn staff_cannot_target_a_remote_member_of_a_hosted_channel() {
    let room = RoomKey::random().id();
    for action in ["remove_from_channel", "allow_in_channel"] {
        let value = serde_json::json!({"action":action,"room":room,"name":"kim@example.net"});
        assert!(serde_json::from_value::<hermod_proto::AdminRequest>(value).is_err());
    }
}

/// A server follows a channel for its people in it. When the last of
/// them is banned, blocked from the channel or cut off, it has nobody
/// to follow the channel for: it is sent nothing more of it, what
/// waited for it is dropped, and it deletes what it kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_with_nobody_left_in_a_channel_follows_it_no_more() {
    use hermod_proto::moderation::{Admin, Level, NextRoster, Policy};
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let mut sam = Person::login(&all[1], "Sam", "sam-device").await;
    sam.publish_keys().await;
    let mut ana = Person::login(&all[1], "Ana", "ana-device").await;
    ana.publish_keys().await;
    let mut eve = Person::login(&all[2], "Ana", "eve-device").await;
    eve.publish_keys().await;

    // An invite-only channel on Kim's server.
    let key = RoomKey::random();
    let room = key.id();
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: key.auth_key(),
        federated: true,
        room: room.clone(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    kim.make_ticket_as(&key, &kim_secret).await;
    kim.start(&key).await;

    sam.open(&key, Some(ORG)).await;
    ana.open(&key, Some(ORG)).await;
    eve.open(&key, Some(ORG)).await;
    kim.say(&key, 1, b"one", b"t1").await;
    for person in [&mut sam, &mut ana, &mut eve] {
        assert_eq!(person.hears().await.1, b"one");
    }
    let kept = |n: usize| {
        let db = all[n].db.clone();
        let room = room.clone();
        move || {
            let (db, room) = (db.clone(), room.clone());
            async move { db.hub_items(&room, ORG).await.unwrap() }
        }
    };
    let (at_net, at_edu) = (kept(1), kept(2));
    let followers = || async { all[0].db.room_followers(&room).await.unwrap() };
    let both = vec![EDU.to_string(), NET.to_string()];
    assert_eq!(followers().await, both);
    settles("the followers did not get the message", || async {
        at_net().await > 0 && at_edu().await > 0
    })
    .await;
    let rules = |version: u64, banned: &[&str]| {
        kim_secret.sign_policy(&Policy {
            room: room.clone(),
            version,
            roster: 1,
            banned: banned.iter().map(|b| b.to_string()).collect(),
            private: true,
            ..Policy::default()
        })
    };
    let banned = |e: RoomEvent| matches!(e, RoomEvent::Banned { .. }).then_some(());
    let (sam_address, ana_address) = (sam.address.clone(), ana.address.clone());

    // One of the two on a server is banned: the other is still in the
    // channel, and their server goes on following it.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: rules(1, &[&sam_address]),
    })
    .await;
    sam.find(banned).await;
    kim.say(&key, 1, b"two", b"t2").await;
    assert_eq!(ana.hears().await.1, b"two");
    assert_eq!(eve.hears().await.1, b"two");
    assert_eq!(followers().await, both);
    let before = at_net().await;
    assert!(before > 0);

    // The other is banned too. Their server has nobody left in the
    // channel: it follows it no more, and deletes what it kept.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: rules(2, &[&sam_address, &ana_address]),
    })
    .await;
    ana.find(banned).await;
    settles("a server with nobody in the channel follows it", || async {
        followers().await == vec![EDU.to_string()]
    })
    .await;
    settles("a server with nobody in the channel kept it", || async {
        at_net().await == 0
    })
    .await;
    // What is said from then on goes to the other server alone:
    // nothing waits for the first, and nothing reaches it.
    let edu_had = at_edu().await;
    kim.say(&key, 1, b"three", b"t3").await;
    assert_eq!(eve.hears().await.1, b"three");
    settles("the other server did not get the message", || async {
        at_edu().await > edu_had
    })
    .await;
    assert_eq!(all[0].db.deliveries_waiting(NET).await.unwrap().0, 0);
    assert_eq!(at_net().await, 0);
    assert_eq!(followers().await, vec![EDU.to_string()]);
    // Neither gets back in, and trying does not make their server
    // follow the channel again.
    assert_eq!(gets_in(&mut sam, &key).await, Err("banned".into()));
    assert_eq!(gets_in(&mut ana, &key).await, Err("banned".into()));
    assert_eq!(followers().await, vec![EDU.to_string()]);

    // One of them is let back in: their server follows it again from
    // when they open it.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: rules(3, &[&sam_address]),
    })
    .await;
    eve.find(|e| matches!(e, RoomEvent::ChannelChanged { .. }).then_some(()))
        .await;
    // The ban ended her membership, and the link she first joined with
    // lets her in no second time: she comes back with a new one.
    ana.ask_open(&key, Some(ORG)).await;
    ana.find(|e| {
        matches!(
            e,
            RoomEvent::TicketRefused {
                why: hermod_proto::TicketRefusal::UsedUp,
                ..
            }
        )
        .then_some(())
    })
    .await;
    assert_eq!(followers().await, vec![EDU.to_string()]);
    let again = hermod_proto::JoinTicket::random();
    let request = staff_signed(
        &kim_secret,
        &kim.address,
        RoomRequest::CreateTicket {
            room: room.clone(),
            hash: again.hash().to_vec(),
            key: again.key(),
            label: None,
            expires_in: None,
            uses: None,
            guest: None,
            listener: false,
            made: 0,
            signature: Vec::new(),
        },
    );
    kim.ask(request).await;
    kim.find(|e| matches!(e, RoomEvent::TicketCreated { .. }).then_some(()))
        .await;
    ana.ask_open_with(&key, Some(ORG), &again).await;
    ana.find(|e| matches!(e, RoomEvent::Opened { .. }).then_some(()))
        .await;
    assert_eq!(followers().await, both);
    kim.say(&key, 1, b"four", b"t4").await;
    assert_eq!(ana.hears().await.1, b"four");
    assert_eq!(eve.hears().await.1, b"four");
    settles("the server that follows again got nothing", || async {
        at_net().await > 0
    })
    .await;

    // Only the channel's signed rules remove her. This is also true after a rejoin.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: rules(4, &[&sam_address, &ana_address]),
    })
    .await;
    ana.find(banned).await;
    settles("a server whose people are banned follows it", || async {
        followers().await == vec![EDU.to_string()] && at_net().await == 0
    })
    .await;

    // The operator cuts off the one account of the third server, from
    // the command line: that server follows the channel no more.
    let eve_key = hermod_proto::address_key("ana", EDU);
    assert!(
        all[0]
            .db
            .set_federation_account_blocked(&eve_key, true)
            .await
            .unwrap()
    );
    settles("a server whose people are cut off follows it", || async {
        followers().await.is_empty() && at_edu().await == 0
    })
    .await;
    // Nothing of the channel goes anywhere but to its own server's
    // people now.
    kim.say(&key, 1, b"five", b"t5").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for domain in [NET, EDU] {
        assert_eq!(all[0].db.deliveries_waiting(domain).await.unwrap().0, 0);
    }
    assert!(followers().await.is_empty());
}

/// A server whose people the staff keep out of public channels follows
/// a public channel no more, and one with someone else in it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_whose_people_are_kept_out_of_public_channels_follows_none() {
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let mut sam = Person::login(&all[1], "Sam", "sam-device").await;
    let mut ana = Person::login(&all[1], "Ana", "ana-device").await;
    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    kim.start(&key).await;

    sam.open(&key, Some(ORG)).await;
    ana.open(&key, Some(ORG)).await;
    let followers = || async { all[0].db.room_followers(&room).await.unwrap() };
    assert_eq!(followers().await, vec![NET.to_string()]);

    // From the command line, which the running server acts on at its
    // next check. One of the two is kept out: the other is still in.
    let by = hermod_server::actions::By::operator(ORG);
    let restrict = |name: &'static str| {
        let db = all[0].db.clone();
        async move {
            let address = at(name, NET);
            hermod_server::actions::restrict(&db, by, &address, "", None)
                .await
                .unwrap()
                .unwrap();
        }
    };
    restrict("sam").await;
    sam.find(|e| matches!(e, RoomEvent::Restricted { .. }).then_some(()))
        .await;
    kim.say(&key, 1, b"one", b"t1").await;
    assert_eq!(ana.hears().await.1, b"one");
    assert_eq!(followers().await, vec![NET.to_string()]);
    // Both are: their server has nobody left in the channel.
    restrict("ana").await;
    ana.find(|e| matches!(e, RoomEvent::Restricted { .. }).then_some(()))
        .await;
    settles(
        "a server kept out of public channels follows one",
        || async {
            followers().await.is_empty()
                && all[1].db.hub_items(&room, ORG).await.unwrap() == 0
                && all[0].db.deliveries_waiting(NET).await.unwrap().0 == 0
        },
    )
    .await;
}

/// Across servers as on one: a channel's staff put out and ban only
/// those below them, not someone of their own rank.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn staff_on_another_server_do_not_act_on_those_of_their_own_rank() {
    use hermod_proto::moderation::{Admin, Level, NextRoster, Policy};
    let all = servers(&[ORG, NET, EDU], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, sam_secret) = Person::member(&all[1], "Sam").await;
    let (mut ana, ana_secret) = Person::member(&all[2], "Ana").await;
    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    let staff = |person: &Person, secret: &AccountSecret, level: Level| Admin {
        address: person.address.clone(),
        key: secret.identity_key(),
        level,
    };
    // Kim owns the channel on her server. Sam and Ana, each on another,
    // are its admins.
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![
        staff(&kim, &kim_secret, Level::Owner),
        staff(&sam, &sam_secret, Level::Admin),
        staff(&ana, &ana_secret, Level::Admin),
    ]));
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    let active = kim.start(&key).await;

    sam.open(&key, Some(ORG)).await;
    ana.open(&key, Some(ORG)).await;
    for person in [&mut kim, &mut sam, &mut ana] {
        while person.pull(Duration::from_millis(200)).await {}
        person.room.clear();
    }
    let rules = |version: u64, banned: &[&str]| Policy {
        room: room.clone(),
        version,
        roster: 1,
        banned: banned.iter().map(|b| b.to_string()).collect(),
        ..Policy::default()
    };

    // One admin signs as he should, for this hub and now, and is still
    // refused: the other admin is not below him.
    sam.ask(RoomRequest::Kick {
        room: room.clone(),
        action: kick(&sam_secret, &active, &ana.address.clone(), unix_now()),
    })
    .await;
    assert_eq!(
        refused(&mut sam).await,
        "You cannot kick someone with the same or a higher role in this channel."
    );
    // Nor does he ban her, by her address or by banning her server.
    let ana_address = ana.address.clone();
    for banned in [ana_address.clone(), format!("@{EDU}")] {
        sam.ask(RoomRequest::SetPolicy {
            room: room.clone(),
            policy: sam_secret.sign_policy(&rules(1, &[&banned])),
        })
        .await;
        assert_eq!(
            refused(&mut sam).await,
            "You cannot ban someone with the same or a higher role in this channel.",
            "{banned}"
        );
    }
    // She was not put out, and the channel's rules did not change.
    while ana.pull(Duration::from_millis(200)).await {}
    assert!(
        !ana.room.iter().any(|e| matches!(
            e,
            RoomEvent::Kicked { .. } | RoomEvent::Banned { .. } | RoomEvent::ChannelChanged { .. }
        )),
        "{:?}",
        ana.room
    );
    assert_eq!(
        all[0].db.room_followers(&room).await.unwrap(),
        vec![EDU.to_string(), NET.to_string()]
    );
    // The owner, above both, bans her: she is put out.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: kim_secret.sign_policy(&rules(1, &[&ana_address])),
    })
    .await;
    ana.find(|e| matches!(e, RoomEvent::Banned { .. }).then_some(()))
        .await;
    // The other admin changes something else and signs again that she
    // stays out, which is no ban of his.
    sam.find(|e| matches!(e, RoomEvent::ChannelChanged { .. }).then_some(()))
        .await;
    let mut next = rules(2, &[&ana_address]);
    next.talk_limit = 20;
    sam.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: sam_secret.sign_policy(&next),
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::ChannelChanged { talk_limit: 20, .. }).then_some(()))
        .await;
}

/// A reporter takes back a report after their server's staff passed it
/// on: the other server's copy is withdrawn too, and what it held goes.
#[tokio::test]
async fn a_report_taken_back_is_withdrawn_where_it_was_passed_on() {
    use hermod_proto::{AdminRequest, NewReport, ReportState};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&all[0], &all[1]);
    accounts_are_not_new(org).await;
    org.db.set_moderator("Sam", true).await.unwrap();
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut staff = Person::login(org, "Sam", "sam-device").await;
    let sam_net = at("sam", NET);
    let report = |about: &str| NewReport {
        note: "Every day.".into(),
        items: vec![
            said(&sam_net, "the words"),
            recorded(&sam_net, b"OggS what the reporter's device played"),
        ],
        forward: true,
        forward_with_name: true,
        forward_note: true,
        ..report_about(about)
    };
    // Two reports about people on the other server, both passed on.
    let first = reported(&mut kim, report(&sam_net)).await;
    let second = reported(&mut kim, report(&at("ana", NET))).await;
    for id in [&first, &second] {
        let said = staff_asks(&mut staff, AdminRequest::ForwardReport { id: id.clone() }).await;
        assert!(
            said.starts_with(&format!("Passed report {id} on to {NET}")),
            "{said}"
        );
    }
    let there = || async { net.db.reports(true).await.unwrap() };
    // The other server answers first and keeps a report after.
    settles("the reports did not arrive", || async {
        there().await.len() == 2
    })
    .await;
    let copies = there().await;
    assert!(
        copies.iter().all(|k| k.contents
            && k.report.state == ReportState::Open
            && !k.report.note.is_empty())
    );

    // She takes the first back. Her server deletes what it held, and
    // so does the other.
    kim.send(ClientMessage::ReportWithdraw { id: first.clone() })
        .await;
    kim.wait(|m| (m == ServerMessage::ReportWithdrawn { id: first.clone() }).then_some(()))
        .await;
    settles("the copy that was passed on is still there", || async {
        there().await[0].report.state == ReportState::Withdrawn
    })
    .await;
    let copies = there().await;
    let gone = net
        .db
        .report_with_audio(&copies[0].report.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!gone.contents);
    assert!(gone.report.note.is_empty() && gone.report.items.is_empty());
    assert_eq!(gone.report.forwarded_by.as_deref(), Some(ORG));
    // The other report is as it was, on both servers.
    assert_eq!(copies[1].report.state, ReportState::Open);
    assert!(copies[1].contents && copies[1].report.items.len() == 2);
    let here = org.db.report_with_audio(&second).await.unwrap().unwrap();
    assert_eq!(here.report.state, ReportState::Open);
    // The other server answered, so nothing is owed to it.
    settles("the withdrawal is still to be sent", || async {
        org.db.withdrawals_owed(10).await.unwrap().is_empty()
    })
    .await;
    // The staff there see that it was withdrawn, and cannot act on it.
    net.db.set_moderator("Ana", true).await.unwrap();
    let mut their_staff = Person::login(net, "Ana", "ana-device").await;
    let id = copies[0].report.id.clone();
    assert_eq!(
        staff_asks(
            &mut their_staff,
            AdminRequest::ResolveReport {
                id: id.clone(),
                outcome: hermod_proto::ReportOutcome::Acted
            }
        )
        .await,
        format!("Report {id} is not open.")
    );
}

/// A line to a server that can be slow: it passes on what is sent to
/// the server as it comes, and holds what the server answers for as
/// long as it is told to. A server whose `federation.endpoint` is this
/// line's address is reached through it by the others.
struct SlowLine {
    addr: std::net::SocketAddr,
    to: std::sync::Arc<std::sync::OnceLock<std::net::SocketAddr>>,
    held: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for SlowLine {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SlowLine {
    async fn start() -> SlowLine {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let to = std::sync::Arc::new(std::sync::OnceLock::new());
        let (held, _) = tokio::sync::watch::channel(false);
        let task = tokio::spawn({
            let (to, held) = (to.clone(), held.clone());
            async move {
                while let Ok((client, _)) = listener.accept().await {
                    let Some(server) = to.get().copied() else {
                        continue;
                    };
                    let mut held = held.subscribe();
                    tokio::spawn(async move {
                        let Ok(server) = TcpStream::connect(server).await else {
                            return;
                        };
                        let (mut from_client, mut to_client) = client.into_split();
                        let (mut from_server, mut to_server) = server.into_split();
                        tokio::spawn(async move {
                            let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
                        });
                        let mut answer = vec![0; 16 * 1024];
                        while let Ok(n) = from_server.read(&mut answer).await {
                            if n == 0 || held.wait_for(|held| !held).await.is_err() {
                                break;
                            }
                            if to_client.write_all(&answer[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        });
        SlowLine {
            addr,
            to,
            held,
            task,
        }
    }

    /// The `federation.endpoint` of the server behind the line.
    fn endpoint(&self) -> String {
        format!("http://{}/s2s/1", self.addr)
    }

    /// Says which server is behind the line.
    fn leads_to(&self, server: &Server) {
        let addr = server
            .url
            .trim_start_matches("ws://")
            .trim_end_matches("/ws")
            .parse()
            .unwrap();
        self.to.set(addr).unwrap();
    }

    /// Holds what the server answers, or lets it through again.
    fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }
}

/// A reporter takes a report back in the moment their server's staff
/// pass it on: the other server has its copy, and has not answered
/// yet. When the answer comes, the reporter's server finds the report
/// withdrawn, tells the staff member so, and has the other server
/// withdraw its copy. Nothing of the report stays on either.
#[tokio::test]
async fn a_report_taken_back_while_it_is_passed_on_is_withdrawn_at_the_other_server() {
    use hermod_proto::{AdminRequest, NewReport, ReportState};
    let line = SlowLine::start().await;
    let all = servers(&[ORG, NET], |domain, federation| {
        if domain == NET {
            federation.endpoint = Some(line.endpoint());
        }
    })
    .await;
    let (org, net) = (&all[0], &all[1]);
    line.leads_to(net);
    accounts_are_not_new(org).await;
    org.db.set_moderator("Sam", true).await.unwrap();
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut staff = Person::login(org, "Sam", "sam-device").await;
    let sam_net = at("sam", NET);
    let report = |about: &str| NewReport {
        note: "Every day.".into(),
        items: vec![
            said(&sam_net, "the words"),
            recorded(&sam_net, b"OggS what the reporter's device played"),
        ],
        forward: true,
        forward_with_name: true,
        forward_note: true,
        ..report_about(about)
    };
    let there = || async { net.db.reports(true).await.unwrap() };
    // One report goes over first, so the two servers know each other's
    // keys before the line is slow.
    let first = reported(&mut kim, report(&at("ana", NET))).await;
    let said = staff_asks(
        &mut staff,
        AdminRequest::ForwardReport { id: first.clone() },
    )
    .await;
    assert!(
        said.starts_with(&format!("Passed report {first} on")),
        "{said}"
    );
    settles("the first report did not arrive", || async {
        there().await.len() == 1
    })
    .await;

    // The second is passed on, and the answer is held on the way back.
    let second = reported(&mut kim, report(&sam_net)).await;
    line.hold(true);
    staff
        .send(ClientMessage::Admin(AdminRequest::ForwardReport {
            id: second.clone(),
        }))
        .await;
    settles("the second report did not arrive", || async {
        there().await.len() == 2
    })
    .await;
    let copy = there()
        .await
        .into_iter()
        .find(|k| k.report.about == report_about(&sam_net).about)
        .expect("no copy of the second report");
    assert!(copy.contents && copy.report.state == ReportState::Open);

    // Kim takes it back while her server waits for the answer. Her
    // server owes the other nothing yet: it does not know that the
    // report got there.
    kim.send(ClientMessage::ReportWithdraw { id: second.clone() })
        .await;
    kim.wait(|m| (m == ServerMessage::ReportWithdrawn { id: second.clone() }).then_some(()))
        .await;
    assert!(org.db.withdrawals_owed(10).await.unwrap().is_empty());
    let still = net
        .db
        .report_with_audio(&copy.report.id)
        .await
        .unwrap()
        .unwrap();
    assert!(still.contents && still.report.state == ReportState::Open);

    // The answer comes. The staff member is told what happened, and the
    // other server's copy is withdrawn with nothing left in it.
    line.hold(false);
    assert_eq!(
        staff_told(&mut staff).await,
        format!(
            "Report {second} was taken back by its reporter while it was passed on. {NET} is told to withdraw its copy."
        )
    );
    settles("the copy that was passed on is still open", || async {
        let copy = net.db.report_with_audio(&copy.report.id).await.unwrap();
        copy.is_some_and(|k| k.report.state == ReportState::Withdrawn && !k.contents)
    })
    .await;
    let gone = net
        .db
        .report_with_audio(&copy.report.id)
        .await
        .unwrap()
        .unwrap();
    assert!(gone.report.note.is_empty() && gone.report.items.is_empty());
    settles("the withdrawal is still to be sent", || async {
        org.db.withdrawals_owed(10).await.unwrap().is_empty()
    })
    .await;
    // The first report is as it was on both servers.
    let other = there()
        .await
        .into_iter()
        .find(|k| k.report.id != copy.report.id)
        .unwrap();
    assert!(other.contents && other.report.state == ReportState::Open);
    let here = org.db.report_with_audio(&first).await.unwrap().unwrap();
    assert_eq!(here.report.state, ReportState::Open);
}

/// An account's pool of invite-only channels is its own server's: one
/// from another server makes none here, joining a channel uses no slot,
/// and a channel on another server is not one of its own on this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_of_another_server_uses_none_of_this_servers_channels() {
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    use hermod_proto::{AdminRequest, ChannelPool, SettingsChange};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    // On example.org an account has one invite-only channel.
    all[0].db.set_owner("Ana", true).await.unwrap();
    let mut owner = Person::login(&all[0], "Ana", "owner-device").await;
    owner
        .send(ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                private_channels_per_account: Some(1),
                ..Default::default()
            },
        }))
        .await;
    owner
        .wait(|m| matches!(m, ServerMessage::AdminState { .. }).then_some(()))
        .await;
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, sam_secret) = Person::member(&all[1], "Sam").await;
    async fn limits(person: &mut Person) -> ChannelPool {
        person.send(ClientMessage::ChannelLimits).await;
        person
            .wait(|m| match m {
                ServerMessage::ChannelLimits { private, .. } => Some(private),
                _ => None,
            })
            .await
    }
    let first = |secret: &AccountSecret, address: &str, room: &str| {
        secret.sign_roster(&NextRoster::first(room).roster(vec![Admin {
            address: address.to_string(),
            key: secret.identity_key(),
            level: Level::Owner,
        }]))
    };
    async fn made(
        person: &mut Person,
        key: &RoomKey,
        roster: hermod_proto::moderation::SignedRoster,
        secret: &AccountSecret,
    ) {
        let room = key.id();
        person
            .ask(RoomRequest::PrivateChannelCreate {
                auth_key: key.auth_key(),
                federated: true,
                room: room.clone(),
                roster,
                rules: None,
            })
            .await;
        person
            .find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
            .await;
        person.open(key, None).await;
        person.make_ticket_as(key, secret).await;
        person.start(key).await;
    }
    // Sam's channel on his own server, which Kim joins from hers.
    let theirs = RoomKey::random();
    let roster = first(&sam_secret, &sam.address, &theirs.id());
    made(&mut sam, &theirs, roster, &sam_secret).await;
    kim.open(&theirs, Some(NET)).await;
    // It is not one of hers on example.org, where she still has her one.
    assert_eq!(limits(&mut kim).await.used, 0);
    let hers = RoomKey::random();
    let roster = first(&kim_secret, &kim.address, &hers.id());
    made(&mut kim, &hers, roster, &kim_secret).await;
    assert_eq!(
        limits(&mut kim).await,
        ChannelPool {
            allowed: true,
            used: 1,
            most: 1
        }
    );
    // A second is refused her, whatever she has joined elsewhere.
    let second = RoomKey::random();
    let roster = first(&kim_secret, &kim.address, &second.id());
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: second.auth_key(),
        federated: true,
        room: second.id(),
        roster,
        rules: None,
    })
    .await;
    assert_eq!(
        refused(&mut kim).await,
        "You have 1 invite-only channels, the most this server allows one account. Deleting one frees a slot."
    );
    // Sam joins hers. That uses none of her pool, and what he made at
    // home is counted there alone, against his own server's number.
    sam.open(&hers, Some(ORG)).await;
    assert_eq!(limits(&mut kim).await.used, 1);
    assert_eq!(
        limits(&mut sam).await,
        ChannelPool {
            allowed: true,
            used: 1,
            most: 25
        }
    );
    // What he makes next is made on his own server too: an account
    // makes no channels on another.
    let third = RoomKey::random();
    let roster = first(&sam_secret, &sam.address, &third.id());
    sam.ask(RoomRequest::PrivateChannelCreate {
        auth_key: third.auth_key(),
        federated: true,
        room: third.id(),
        roster,
        rules: None,
    })
    .await;
    sam.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    assert_eq!(limits(&mut sam).await.used, 2);
    assert_eq!(limits(&mut kim).await.used, 1);
}

/// The server that hosts a channel holds it to its own number of
/// members, counting those of other servers, whatever number the
/// servers they come from have.
/// The accounts of one other server hold at most half of a channel's
/// places, so no one server fills a channel with accounts it made up.
/// A place is free again when its holder leaves the channel for good,
/// which reaches the hosting server through the account's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_other_server_holds_half_of_a_channels_places() {
    use hermod_proto::{AdminRequest, SettingsChange};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    all[0].db.set_owner("Ana", true).await.unwrap();
    let mut owner = Person::login(&all[0], "Ana", "owner-device").await;
    owner
        .send(ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                public_members_per_channel: Some(4),
                ..Default::default()
            },
        }))
        .await;
    owner
        .wait(|m| matches!(m, ServerMessage::AdminState { .. }).then_some(()))
        .await;
    all[1].db.create_user("Bo", PASSWORD).await.unwrap();
    let (mut kim, _) = Person::member(&all[0], "Kim").await;
    let mut sam = Person::login(&all[1], "Sam", "sam-device").await;
    let mut ana = Person::login(&all[1], "Ana", "ana-device").await;
    let mut bo = Person::login(&all[1], "Bo", "bo-device").await;
    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster: founder(&kim, &room),
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    kim.start(&key).await;

    // Two of example.net's accounts come in: half of the four places.
    sam.open(&key, Some(ORG)).await;
    ana.open(&key, Some(ORG)).await;
    // A third is told that its server has its share, and how many that
    // is, though the channel has a place left.
    async fn share(person: &mut Person, key: &RoomKey) -> u32 {
        person.ask_open(key, Some(ORG)).await;
        person
            .find(|e| match e {
                RoomEvent::ChannelFull {
                    members,
                    from_server: true,
                    ..
                } => Some(members),
                _ => None,
            })
            .await
    }
    assert_eq!(share(&mut bo, &key).await, 2);
    assert_eq!(all[0].db.member_status(&room, 0).await.unwrap().0, 3);
    // Those who are members come back.
    sam.ask(RoomRequest::Leave { room: room.clone() }).await;
    sam.open(&key, Some(ORG)).await;
    // The hosting server's own accounts are not held to a share.
    let mut here = Person::login(&all[0], "Sam", "here-device").await;
    here.open(&key, None).await;
    // Sam leaves the channel for good. His place is free on
    // example.org, and Bo takes it.
    sam.ask(RoomRequest::LeaveChannel { room: room.clone() })
        .await;
    settles("example.org forgot that Sam was a member", || async {
        all[0].db.members_of_server(&room, NET).await.unwrap() == 1
    })
    .await;
    bo.open(&key, Some(ORG)).await;
    assert_eq!(all[0].db.members_of_server(&room, NET).await.unwrap(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hosting_server_counts_members_of_every_server() {
    use hermod_proto::{AdminRequest, SettingsChange};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    // Two members to a public channel on example.org, one on
    // example.net.
    for (server, most) in [(&all[0], 2), (&all[1], 1)] {
        server.db.set_owner("Ana", true).await.unwrap();
        let mut owner = Person::login(server, "Ana", "owner-device").await;
        owner
            .send(ClientMessage::Admin(AdminRequest::SetSettings {
                change: SettingsChange {
                    public_members_per_channel: Some(most),
                    ..Default::default()
                },
            }))
            .await;
        owner
            .wait(|m| matches!(m, ServerMessage::AdminState { .. }).then_some(()))
            .await;
    }
    let (mut kim, _) = Person::member(&all[0], "Kim").await;
    let mut sam = Person::login(&all[1], "Sam", "sam-device").await;
    let key = RoomKey::for_channel("Lobby", ORG, hermod_proto::Reach::Federated);
    let room = key.id();
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Lobby".into(),
        roster: founder(&kim, &room),
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    kim.start(&key).await;

    // Sam comes in from example.net, whose own number of one does not
    // count here, and is the second member.
    sam.open(&key, Some(ORG)).await;
    async fn full(person: &mut Person, key: &RoomKey, hub: Option<&str>) -> u32 {
        person.ask_open(key, hub).await;
        person
            .find(|e| match e {
                RoomEvent::ChannelFull {
                    room,
                    members,
                    from_server: false,
                } => {
                    assert_eq!(room, key.id());
                    Some(members)
                }
                _ => None,
            })
            .await
    }
    // A third is told the channel is full: one of the hosting server's
    // own accounts, and one from the other server, through its server.
    let mut here = Person::login(&all[0], "Sam", "here-device").await;
    assert_eq!(full(&mut here, &key, None).await, 2);
    let mut there = Person::login(&all[1], "Kim", "there-device").await;
    assert_eq!(full(&mut there, &key, Some(ORG)).await, 2);
    // It can ask again: nothing of the refused opening is kept.
    assert_eq!(full(&mut there, &key, Some(ORG)).await, 2);
    // Sam is a member, and comes back after leaving.
    sam.ask(RoomRequest::Leave { room: room.clone() }).await;
    sam.open(&key, Some(ORG)).await;
    // The hosting server's admin gives the channel room for one more.
    let mut owner = Person::login(&all[0], "Ana", "owner-device-2").await;
    owner
        .send(ClientMessage::Admin(AdminRequest::PublicChannels))
        .await;
    let listed = owner
        .wait(|m| match m {
            ServerMessage::ServerChannels { channels } => Some(channels),
            _ => None,
        })
        .await;
    let lobby = listed.iter().find(|c| c.name == "Lobby").unwrap();
    owner
        .send(ClientMessage::Admin(AdminRequest::SetChannelMembers {
            reference: lobby.reference,
            revision: lobby.revision,
            operation: report_id(),
            most: Some(3),
        }))
        .await;
    owner
        .wait(|m| matches!(m, ServerMessage::AdminState { .. }).then_some(()))
        .await;
    there.open(&key, Some(ORG)).await;
    assert_eq!(full(&mut here, &key, None).await, 3);
}

// What the hub answers a remote `open` that carries `ticket`.
async fn try_open(
    person: &mut Person,
    key: &RoomKey,
    ticket: Option<&hermod_proto::JoinTicket>,
    accept: Option<hermod_proto::JoinAccept>,
) -> Result<(), hermod_proto::TicketRefusal> {
    open_signed(person, key, ticket, accept).await.map(|_| ())
}

async fn open_signed(
    person: &mut Person,
    key: &RoomKey,
    ticket: Option<&hermod_proto::JoinTicket>,
    accept: Option<hermod_proto::JoinAccept>,
) -> Result<hermod_proto::JoinNote, hermod_proto::TicketRefusal> {
    // A proof is taken once: each is made for a second of its own.
    let at = unix_now();
    while person.challenge.is_empty() {
        assert!(person.pull(WAIT).await, "no challenge");
    }
    person
        .ask(RoomRequest::Open {
            room: key.id(),
            hub: Some(ORG.into()),
            at: Some(at),
            auth_key: key.auth_key(),
            proof: key.prove_remote(&person.challenge, ORG, &person.address, at),
            watch: None,
            // Without one from the test, the device signs for a
            // ticket that is no guest pass and not listen-only, if
            // the account has keys.
            accept: accept
                .or_else(|| ticket.and_then(|ticket| person.accept(key, ticket, 0, false))),
            keep: None,
        })
        .await;
    person
        .find(|e| match e {
            RoomEvent::Opened { ticket, accept, .. } => Some(Ok(hermod_proto::JoinNote {
                ticket,
                accept: accept.map(|a| *a),
            })),
            RoomEvent::TicketRefused { why, .. } => Some(Err(why)),
            _ => None,
        })
        .await
}

async fn private_remote_member(
    all: &[Server],
) -> (
    Person,
    AccountSecret,
    Person,
    Person,
    RoomKey,
    groups::Active,
) {
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    use hermod_proto::{JoinTicket, TicketRefusal};
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut sam, _) = Person::member(&all[1], "Sam").await;
    let mut ana = Person::login(&all[1], "Ana", "ana-device").await;
    ana.publish_keys().await;
    let key = RoomKey::random();
    let room = key.id();
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: key.auth_key(),
        federated: true,
        room: room.clone(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    kim.open_bare(&key, None).await;
    let mut group = kim.start(&key).await;

    // The key alone lets nobody in from another server either.
    assert_eq!(
        try_open(&mut sam, &key, None, None).await,
        Err(TicketRefusal::Needed)
    );
    assert_eq!(
        try_open(&mut sam, &key, Some(&JoinTicket::random()), None).await,
        Err(TicketRefusal::Unknown)
    );
    // Kim makes a ticket for one account. Sam joins with it from
    // example.net; Ana comes too late.
    let ticket = JoinTicket::random();
    kim.ask(staff_signed(
        &kim_secret,
        &kim.address,
        RoomRequest::CreateTicket {
            room: room.clone(),
            hash: ticket.hash().to_vec(),
            key: ticket.key(),
            label: None,
            expires_in: None,
            uses: Some(1),
            guest: None,
            listener: false,
            made: 0,
            signature: Vec::new(),
        },
    ))
    .await;
    kim.find(|e| matches!(e, RoomEvent::TicketCreated { .. }).then_some(()))
        .await;
    assert_eq!(try_open(&mut sam, &key, Some(&ticket), None).await, Ok(()));
    assert_eq!(
        try_open(&mut ana, &key, Some(&ticket), None).await,
        Err(TicketRefusal::UsedUp)
    );
    // Sam is a member where the channel is, and comes back without one.
    sam.ask(RoomRequest::Leave { room: room.clone() }).await;
    let note = open_signed(&mut sam, &key, None, None).await.unwrap();
    assert!(note.ticket.is_some() && note.accept.is_some());
    sam.bind(ORG, &group.position.group).await;
    group.join_with_note(&mut sam, &key, &note.to_bytes()).await;
    (kim, kim_secret, sam, ana, key, group)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_host_can_act_on_a_remote_members_private_case() {
    use hermod_proto::{
        AdminRequest, NewReport, ReportAbout, ReportState,
        report::{ANOTHER_MEMBER, THE_REPORTER},
    };
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (host, home) = (&all[0], &all[1]);
    let (_kim, _, mut sam, _ana, key, group) = private_remote_member(&all).await;
    let room = key.id();
    home.db.set_moderator("Kim", true).await.unwrap();
    host.db.set_moderator("Ana", true).await.unwrap();
    let mut reviewer = Person::login(home, "Kim", "reviewer").await;
    let mut staff = Person::login(host, "Ana", "host-reviewer").await;
    let route = group.case_route(&mut sam).await;
    let report = NewReport {
        about: ReportAbout::PrivateChannel { room: room.clone() },
        room: Some(room.clone()),
        hub: Some(ORG.into()),
        route: Some(route),
        items: vec![
            said(&sam.address, "Selected words"),
            recorded("kim@example.org", b"OggS selected audio"),
        ],
        note: "For the home staff only".into(),
        forward: true,
        ..report_about("sam@example.net")
    };
    let id = reported(&mut sam, report).await;
    async fn detail(person: &mut Person, id: &str) -> hermod_proto::report::CaseDetail {
        person
            .send(ClientMessage::Admin(AdminRequest::CaseDetail {
                id: id.into(),
            }))
            .await;
        person
            .wait(|m| match m {
                ServerMessage::CaseDetail { detail } => Some(*detail),
                _ => None,
            })
            .await
    }
    let here = detail(&mut reviewer, &id).await;
    assert!(here.revision.is_none());
    assert_eq!(here.destination.as_deref(), Some(ORG));
    let passed = staff_asks(
        &mut reviewer,
        AdminRequest::ForwardReport { id: id.clone() },
    )
    .await;
    assert_eq!(passed, format!("Passed report {id} on to {ORG}."));
    settles("no private case", || async {
        host.db.reports(false).await.unwrap().len() == 1
    })
    .await;
    let copy = host.db.reports(false).await.unwrap().pop().unwrap().report;
    assert_ne!(copy.id, id);
    let there = detail(&mut staff, &copy.id).await;
    assert!(there.revision.is_some());
    assert!(there.from.is_empty() && there.note.is_empty());
    assert_eq!(there.items[0].from, THE_REPORTER);
    assert_eq!(there.items[1].from, ANOTHER_MEMBER);
    assert!(there.items.iter().all(|i| i.seq.is_none()));
    for view in [here, there] {
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains(&room));
        assert!(!json.contains(&serde_json::to_string(&route.binding).unwrap()));
    }
    sam.send(ClientMessage::ReportWithdraw { id: id.clone() })
        .await;
    sam.wait(|m| (m == ServerMessage::ReportWithdrawn { id: id.clone() }).then_some(()))
        .await;
    settles("the host kept a withdrawn private case", || async {
        let kept = host.db.report_with_audio(&copy.id).await.unwrap().unwrap();
        kept.report.state == ReportState::Withdrawn
            && !kept.contents
            && kept.report.items.is_empty()
    })
    .await;
    assert!(detail(&mut staff, &copy.id).await.revision.is_none());
}

/// An account of another server joins an invite-only channel with a
/// join ticket like anyone: the server that hosts the channel checks
/// it and counts the use, and the account's own server passes it on
/// and keeps nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_hosting_server_checks_the_join_tickets_of_other_servers_accounts() {
    use hermod_proto::{JoinTicket, TicketRefusal};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (mut kim, kim_secret, mut sam, mut ana, key, group) = private_remote_member(&all).await;
    let room = key.id();
    group.case_route(&mut sam).await;
    // The tickets are the hub's alone: Sam's server keeps none, not
    // even the hash, and counts no use.
    let kept = |server: &Server| {
        let db = server.db.clone();
        let room = room.clone();
        async move { db.tickets(&room, None).await.unwrap().len() }
    };
    assert_eq!(kept(&all[1]).await, 0);
    // A member on another server makes a ticket too, through its own
    // server, and the hub lists it under their address.
    let sams = JoinTicket::random();
    sam.ask(RoomRequest::CreateTicket {
        room: room.clone(),
        hash: sams.hash().to_vec(),
        key: sams.key(),
        label: Some("From Sam".into()),
        expires_in: Some(3600),
        uses: None,
        guest: None,
        listener: false,
        made: 0,
        signature: Vec::new(),
    })
    .await;
    sam.find(|e| matches!(e, RoomEvent::TicketCreated { .. }).then_some(()))
        .await;
    let listed = all[0].db.tickets(&room, None).await.unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].by, sam.address);
    assert_eq!(listed[0].label.as_deref(), Some("From Sam"));
    assert_eq!(kept(&all[1]).await, 0);
    assert_eq!(try_open(&mut ana, &key, Some(&sams), None).await, Ok(()));

    // A guest pass works for someone on another server as for one of
    // the hub's own: Bo of example.net is a guest for two seconds. He
    // and the members here and there are told until when. Then the
    // hub puts him out, tells him through his server, asks a member's
    // device to take him out of the group, and tells the owner that
    // the key is due a move.
    all[1].db.create_user("Bo", PASSWORD).await.unwrap();
    let (mut bo, bo_secret) = Person::with_keys(&all[1], "Bo").await;
    let bo_address = bo.address.clone();
    let pass = JoinTicket::random();
    kim.ask(staff_signed(
        &kim_secret,
        &kim.address,
        RoomRequest::CreateTicket {
            room: room.clone(),
            hash: pass.hash().to_vec(),
            key: pass.key(),
            label: None,
            expires_in: None,
            uses: Some(1),
            guest: Some(2),
            listener: false,
            made: 0,
            signature: Vec::new(),
        },
    ))
    .await;
    kim.find(|e| matches!(e, RoomEvent::TicketCreated { .. }).then_some(()))
        .await;
    // By the clock itself: `unix_now` runs ahead of it.
    let clock = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let before = clock();
    // Bo's device signs for the pass, and the hub checks that against
    // the key his own server publishes for him. Without it the hub
    // takes no guest, and counts no use.
    assert_eq!(
        try_open(&mut bo, &key, Some(&pass), None).await,
        Err(TicketRefusal::Terms)
    );
    let signed = bo_secret.sign_join_accept(&room, &bo_address, &pass, 2, false, clock());
    assert_eq!(
        try_open(&mut bo, &key, Some(&pass), Some(signed.clone())).await,
        Ok(())
    );
    let guests = |e: RoomEvent| match e {
        RoomEvent::Passes { guests, .. } if !guests.is_empty() => Some(guests),
        _ => None,
    };
    for person in [&mut kim, &mut sam, &mut bo] {
        let guests = person.find(guests).await;
        assert_eq!(guests.len(), 1, "{guests:?}");
        assert_eq!(guests[0].address, bo_address);
        assert_eq!(&guests[0].accept, &signed);
        assert!(
            (before + 2..=before + 4).contains(&guests[0].until),
            "{guests:?}"
        );
    }
    bo.find(|e| matches!(e, RoomEvent::GuestEnded { .. }).then_some(()))
        .await;
    // The host and follower both see the pass disappear. No member
    // is told to remove a device on the bare acceptance.
    for person in [&mut kim, &mut sam] {
        person
            .find(|e| match e {
                RoomEvent::Passes { guests, .. } if guests.is_empty() => Some(()),
                RoomEvent::Due { carry: true, .. } => panic!("unexpected guest carrier"),
                _ => None,
            })
            .await;
    }
    assert!(all[0].db.dues(&room).await.unwrap().is_empty());
    assert!(signed.holds(&room, &bo_secret.identity_key()));
    assert!(clock() <= before + 6, "the pass ended late");
    // Bo is no member any more, and the pass is used up.
    assert_eq!(
        try_open(&mut bo, &key, None, None).await,
        Err(TicketRefusal::Needed)
    );
    assert_eq!(
        try_open(&mut bo, &key, Some(&pass), None).await,
        Err(TicketRefusal::UsedUp)
    );

    // A listen-only ticket makes someone on another server a Listener
    // as it does one of the hub's own: Bo comes back with one, the
    // members here and there are told, and the hub refuses him the
    // floor and messages through his own server.
    let listen = JoinTicket::random();
    kim.ask(staff_signed(
        &kim_secret,
        &kim.address,
        RoomRequest::CreateTicket {
            room: room.clone(),
            hash: listen.hash().to_vec(),
            key: listen.key(),
            label: None,
            expires_in: None,
            uses: Some(1),
            guest: None,
            listener: true,
            made: 0,
            signature: Vec::new(),
        },
    ))
    .await;
    kim.find(|e| matches!(e, RoomEvent::TicketCreated { .. }).then_some(()))
        .await;
    // Bo's device signs that he joins to listen: without that the hub
    // takes him with no such ticket.
    assert_eq!(
        try_open(&mut bo, &key, Some(&listen), None).await,
        Err(TicketRefusal::Terms)
    );
    let listens = bo_secret.sign_join_accept(&room, &bo_address, &listen, 0, true, clock());
    assert_eq!(
        try_open(&mut bo, &key, Some(&listen), Some(listens.clone())).await,
        Ok(())
    );
    // The members here and there are handed what Bo signed.
    let listeners = |e: RoomEvent| match e {
        RoomEvent::Passes { listeners, .. } if !listeners.is_empty() => Some(listeners),
        _ => None,
    };
    for person in [&mut kim, &mut sam, &mut bo] {
        assert_eq!(person.find(listeners).await, std::slice::from_ref(&listens));
    }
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
            epoch: group.position.epoch,
            data: b"text".to_vec(),
        },
        data: b"text".to_vec(),
        owner: None,
    };
    let refused = |e: RoomEvent| matches!(e, RoomEvent::ListenOnly { .. }).then_some(());
    for request in [talk(), write()] {
        bo.ask(request).await;
        bo.find(refused).await;
    }
    // Sam, a member on the same server, talks.
    sam.ask(talk()).await;
    sam.find(|e| matches!(e, RoomEvent::TalkGranted { .. }).then_some(()))
        .await;
    sam.ask(RoomRequest::TalkEnd).await;
    // The owner lists Sam as a Listener in the signed rules: the hub
    // holds him to them from another server too.
    kim.ask(RoomRequest::SetPolicy {
        room: room.clone(),
        policy: kim_secret.sign_policy(&hermod_proto::moderation::Policy {
            room: room.clone(),
            version: 1,
            roster: 1,
            private: true,
            listeners: vec![hermod_proto::moderation::listener_mark(&sam.address)],
            ..Default::default()
        }),
    })
    .await;
    sam.find(|e| matches!(e, RoomEvent::ChannelChanged { .. }).then_some(()))
        .await;
    for request in [talk(), write()] {
        sam.ask(request).await;
        sam.find(refused).await;
    }
    // Nothing of it is in either server's record of staff actions.
    for server in &all {
        assert!(server.db.audit_list(0).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn the_public_list_and_requests_to_join_cross_servers() {
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    use hermod_proto::{AskResult, ListedChannel};
    let all = servers(&[ORG, NET], |domain, federation| {
        // One account of another server asks here only so often.
        if domain == ORG {
            federation.limits.notes_per_sender_per_minute = 6;
        }
    })
    .await;
    let (mut kim, kim_secret) = Person::with_keys(&all[0], "Kim").await;
    let mut sam = Person::login(&all[1], "Sam", "sam-device").await;
    let (mut ana, ana_secret) = Person::with_keys(&all[1], "Ana").await;

    // Kim's invite-only channel on example.org has an admin on
    // example.net, Ana. Kim puts it on example.org's public list.
    let key = RoomKey::random();
    let room = key.id();
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![
        Admin {
            address: kim.address.clone(),
            key: kim_secret.identity_key(),
            level: Level::Owner,
        },
        Admin {
            address: ana.address.clone(),
            key: ana_secret.identity_key(),
            level: Level::Admin,
        },
    ]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: key.auth_key(),
        federated: true,
        room: room.clone(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    let list = |kim: &Person, secret: &AccountSecret, room: &str, name: &str, about: &str| {
        RoomRequest::ListChannel {
            room: room.into(),
            name: name.into(),
            description: Some(about.into()),
            signature: secret.sign_admin_action(
                &kim.challenge,
                room,
                &hermod_proto::list_channel_action(name, about),
            ),
        }
    };
    let request = list(&kim, &kim_secret, &room, "General", "Talk about everything");
    kim.ask(request).await;
    kim.find(|e| matches!(e, RoomEvent::ChannelListed { .. }).then_some(()))
        .await;
    // A second listed channel, and a public one, take nobody from
    // example.net: the operator's list names another server for each.
    let members = RoomKey::random();
    let roster = kim_secret.sign_roster(&NextRoster::first(&members.id()).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: members.auth_key(),
        federated: true,
        room: members.id(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    kim.open(&members, None).await;
    let request = list(&kim, &kim_secret, &members.id(), "Members", "For members");
    kim.ask(request).await;
    kim.find(|e| matches!(e, RoomEvent::ChannelListed { .. }).then_some(()))
        .await;
    let db = &all[0].db;
    for name in ["Lobby", "Locals"] {
        db.create_channel(
            name,
            ORG,
            &public::staff(name, ORG, hermod_proto::Reach::Federated),
            public::operator(db).await,
            hermod_proto::Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();
    }
    for closed in [
        members.id(),
        RoomKey::for_channel("Locals", ORG, hermod_proto::Reach::Federated).id(),
    ] {
        assert!(db.allow_channel_server(&closed, COM).await.unwrap());
    }

    let entry = |name: &str, about: Option<&str>| ListedChannel {
        local: false,
        name: name.into(),
        description: about.map(str::to_string),
        invite_only: about.is_some(),
        requests: about.is_some(),
    };
    let general = entry("General", Some("Talk about everything"));
    // Kim, on example.org, is given all of its list.
    kim.ask(RoomRequest::ChannelList { domain: None }).await;
    assert_eq!(
        kim.find(|e| match e {
            RoomEvent::ChannelList { channels, .. } => Some(channels),
            _ => None,
        })
        .await,
        [
            general.clone(),
            entry("Lobby", None),
            entry("Locals", None),
            entry("Members", Some("For members")),
        ]
    );
    // Sam, on example.net, is given what takes people from example.net:
    // the two closed channels are not there, as if there were none.
    sam.ask(RoomRequest::ChannelList {
        domain: Some(format!(" {} ", ORG.to_uppercase())),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::ChannelList {
            domain: Some(ORG.into()),
            channels: vec![general.clone(), entry("Lobby", None)],
            more: false,
            problem: None,
        }
    );
    // A server that cannot be reached has no list to give.
    sam.ask(RoomRequest::ChannelList {
        domain: Some(COM.into()),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::ChannelList {
            domain: Some(COM.into()),
            channels: Vec::new(),
            more: false,
            problem: Some(LookupProblem::Unreachable),
        }
    );
    // Looking a listed name up from example.net finds it, and says it is
    // invite only; the closed one is not found.
    for (name, found) in [("general", Some("General")), ("members", None)] {
        sam.ask(RoomRequest::ChannelFind {
            reach: None,
            name: channel_at(name, ORG),
        })
        .await;
        assert_eq!(
            sam.event().await,
            RoomEvent::Channel {
                local: false,
                query: channel_at(name, ORG),
                name: found.map(|n| channel_at(n, ORG)),
                created: false,
                invite_only: found.is_some(),
                problem: None,
            }
        );
    }

    // Sam asks to join from example.net. Kim, who has the channel open,
    // is told who asks.
    async fn ask(person: &mut Person, name: &str) -> Result<AskResult, LookupProblem> {
        person
            .ask(RoomRequest::AskToJoin {
                name: name.into(),
                token: hermod_proto::RequestToken::random(),
            })
            .await;
        person
            .find(|e| match e {
                RoomEvent::Asked {
                    name: asked,
                    result,
                    problem,
                } if asked == name => Some(result.ok_or_else(|| problem.unwrap())),
                _ => None,
            })
            .await
    }
    async fn waiting(person: &mut Person) -> Vec<String> {
        person
            .find(|e| match e {
                RoomEvent::JoinRequests { waiting, .. } => {
                    Some(waiting.into_iter().map(|w| w.from).collect())
                }
                _ => None,
            })
            .await
    }
    let general_at = channel_at("General", ORG);
    let sams = format!("Sam@{NET}");
    assert_eq!(ask(&mut sam, &general_at).await, Ok(AskResult::Sent));
    assert_eq!(waiting(&mut kim).await, [sams.as_str()]);
    // Asked again, the request is the one that waits. The token Sam's
    // device asks with this time crosses with it, and Kim's device is
    // told it: an invitation that answers the request carries it back.
    let token = hermod_proto::RequestToken::random();
    sam.ask(RoomRequest::AskToJoin {
        name: general_at.clone(),
        token: token.clone(),
    })
    .await;
    let again = sam
        .find(|e| match e {
            RoomEvent::Asked { result, .. } => Some(result),
            _ => None,
        })
        .await;
    assert_eq!(again, Some(AskResult::Waiting));
    let told = kim
        .find(|e| match e {
            RoomEvent::JoinRequests { waiting, .. } => Some(waiting),
            _ => None,
        })
        .await;
    assert_eq!(told.len(), 1);
    assert_eq!(
        (told[0].from.as_str(), &told[0].token),
        (sams.as_str(), &token)
    );
    // An account that is local to example.org asks to join no channel
    // that other servers can reach, on its own server either: the
    // channel's admins, one of them on example.net, are told who asks.
    all[0].db.create_user("Bo", PASSWORD).await.unwrap();
    let bo_id = all[0].db.find_user("Bo").await.unwrap().unwrap().id;
    all[0]
        .db
        .set_local_account(bo_id, true, true)
        .await
        .unwrap();
    let mut bo = Person::login(&all[0], "Bo", "bo-device").await;
    assert_eq!(
        ask(&mut bo, "General").await,
        Err(LookupProblem::LocalAccount)
    );
    let asked: Vec<String> = all[0]
        .db
        .join_requests(&room, hermod_server::history::now())
        .await
        .unwrap()
        .into_iter()
        .map(|w| w.from)
        .collect();
    assert_eq!(asked, [sams.as_str()]);
    // What takes nobody from example.net, what is public and what is
    // not there are all answered alike.
    for name in ["Members", "Lobby", "Locals", "Nowhere"] {
        assert_eq!(
            ask(&mut sam, &channel_at(name, ORG)).await,
            Ok(AskResult::NotListed),
            "{name}"
        );
    }
    assert_eq!(
        ask(&mut sam, &channel_at("General", COM)).await,
        Err(LookupProblem::Unreachable)
    );
    // example.org takes only so many requests a minute from one account
    // of another server: the seventh is turned away, and Sam is told to
    // wait. Ana, of the same server, is still heard.
    assert_eq!(ask(&mut sam, &general_at).await, Ok(AskResult::TooMany));

    // Ana is one of the channel's admins, on example.net. She joins it
    // with a ticket, and is told it is listed and who waits.
    kim.make_ticket_as(&key, &kim_secret).await;
    ana.open(&key, Some(ORG)).await;
    ana.find(|e| {
        matches!(
            e,
            RoomEvent::ChannelListed {
                listing: Some(_),
                ..
            }
        )
        .then_some(())
    })
    .await;
    assert_eq!(waiting(&mut ana).await, [sams.as_str()]);
    // A member has nothing to ask, on whichever server they are.
    assert_eq!(ask(&mut ana, &general_at).await, Ok(AskResult::Member));
    // The public list is example.org's: an account of another server
    // puts nothing on it, whatever it is in the channel.
    let action = hermod_proto::list_channel_action("General", "Mine now");
    let signature = staff_signs(&ana, &ana_secret, &room, ORG, unix_now(), &action);
    ana.ask(RoomRequest::ListChannel {
        room: room.clone(),
        name: "General".into(),
        description: Some("Mine now".into()),
        signature,
    })
    .await;
    assert_eq!(
        refused(&mut ana).await,
        format!("Only an account of {ORG} can put a channel on its public list.")
    );
    // Ana answers Sam's request from example.net: both admins are told
    // nobody waits now.
    let action = hermod_proto::join_request_action(&sams);
    let signature = staff_signs(&ana, &ana_secret, &room, ORG, unix_now(), &action);
    ana.ask(RoomRequest::AnswerJoinRequest {
        room: room.clone(),
        who: sams.clone(),
        signature,
    })
    .await;
    assert_eq!(waiting(&mut ana).await, [] as [&str; 0]);
    assert_eq!(waiting(&mut kim).await, [] as [&str; 0]);
    assert_eq!(db.join_requests(&room, i64::MAX / 2).await.unwrap(), []);
}

/// A channel lives on its own server only until an owner opens it to
/// other servers. Until then another server is told nothing of it: a
/// lookup, the public list and a request to join answer as for a name
/// nobody has, and its accounts do not get into its room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_on_one_server_only_is_not_there_for_another_server() {
    use hermod_proto::moderation::{Admin, Level, NextRoster, Policy};
    use hermod_proto::{AskResult, ListedChannel, Reach};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let (mut ana, ana_secret) = Person::member(&all[0], "Ana").await;
    let mut sam = Person::login(&all[1], "Sam", "sam-device").await;
    let (kims, anas) = (kim.address.clone(), ana.address.clone());
    let staff = |room: &str| {
        kim_secret.sign_roster(&NextRoster::first(room).roster(vec![
            Admin {
                address: kims.clone(),
                key: kim_secret.identity_key(),
                level: Level::Owner,
            },
            Admin {
                address: anas.clone(),
                key: ana_secret.identity_key(),
                level: Level::Admin,
            },
        ]))
    };
    async fn made(person: &mut Person) -> (Option<String>, bool, bool) {
        person
            .find(|e| match e {
                RoomEvent::Channel {
                    name,
                    created,
                    local,
                    ..
                } => Some((name, created, local)),
                _ => None,
            })
            .await
    }
    async fn found(person: &mut Person, name: &str, reach: Option<Reach>) -> RoomEvent {
        person
            .ask(RoomRequest::ChannelFind {
                name: name.into(),
                reach,
            })
            .await;
        person
            .find(|e| matches!(e, RoomEvent::Channel { .. }).then_some(e))
            .await
    }
    async fn ask(person: &mut Person, name: &str) -> Result<AskResult, LookupProblem> {
        person
            .ask(RoomRequest::AskToJoin {
                name: name.into(),
                token: hermod_proto::RequestToken::random(),
            })
            .await;
        person
            .find(|e| match e {
                RoomEvent::Asked {
                    name: asked,
                    result,
                    problem,
                } if asked == name => Some(result.ok_or_else(|| problem.unwrap())),
                _ => None,
            })
            .await
    }

    // A channel made without saying more is for its own server.
    let key = RoomKey::for_channel("Den", ORG, Reach::Local);
    let room = key.id();
    kim.ask(RoomRequest::ChannelCreate {
        name: "Den".into(),
        roster: staff(&room),
        rules: None,
        federated: false,
    })
    .await;
    assert_eq!(made(&mut kim).await, (Some("Den".into()), true, true));
    kim.open(&key, None).await;
    kim.start(&key).await;

    assert!(all[0].db.channel_is_local(&room).await.unwrap());

    // The sign in front of a name says which is meant, and wins over
    // what the request says besides. A channel written with & has no
    // server in its address.
    let cellar = RoomKey::for_channel("Cellar", ORG, Reach::Local);
    kim.ask(RoomRequest::ChannelCreate {
        name: "&Cellar".into(),
        roster: staff(&cellar.id()),
        rules: None,
        federated: true,
    })
    .await;
    assert_eq!(made(&mut kim).await, (Some("Cellar".into()), true, true));
    kim.ask(RoomRequest::ChannelCreate {
        name: format!("&Attic@{ORG}"),
        roster: staff(&cellar.id()),
        rules: None,
        federated: false,
    })
    .await;
    assert!(
        refused(&mut kim)
            .await
            .contains("has no server in its address")
    );
    // Rules that say a channel is on one server only are not ones a
    // channel for other servers starts with, and the server they name
    // is this one. A channel on this server only starts with no rules
    // that leave it out.
    let rules = |room: &str, version: u64, local_to: Option<&str>| Policy {
        room: room.into(),
        version,
        roster: 1,
        local_to: local_to.map(str::to_string),
        ..Policy::default()
    };
    let attic = RoomKey::for_channel("Attic", ORG, Reach::Federated);
    kim.ask(RoomRequest::ChannelCreate {
        name: "#Attic".into(),
        roster: staff(&attic.id()),
        rules: Some(kim_secret.sign_policy(&rules(&attic.id(), 1, Some(ORG)))),
        federated: false,
    })
    .await;
    assert!(
        refused(&mut kim)
            .await
            .contains("first staff list or rules")
    );
    let shed = RoomKey::for_channel("Shed", ORG, Reach::Local);
    for local_to in [Some(NET), None] {
        kim.ask(RoomRequest::ChannelCreate {
            name: "Shed".into(),
            roster: staff(&shed.id()),
            rules: Some(kim_secret.sign_policy(&rules(&shed.id(), 1, local_to))),
            federated: false,
        })
        .await;
        assert!(
            refused(&mut kim)
                .await
                .contains("first staff list or rules"),
            "{local_to:?}"
        );
    }

    // A server has one public channel of a name, whichever it is.
    let open_den = RoomKey::for_channel("Den", ORG, Reach::Federated);
    for name in ["#den", "#DEN", "&Den", "den"] {
        let reach = if name.starts_with('#') {
            Reach::Federated
        } else {
            Reach::Local
        };
        kim.ask(RoomRequest::ChannelCreate {
            name: name.into(),
            roster: staff(&RoomKey::for_channel("Den", ORG, reach).id()),
            rules: None,
            federated: false,
        })
        .await;
        assert_eq!(made(&mut kim).await, (None, false, false), "{name}");
    }
    assert!(
        all[0]
            .db
            .channel_by_room(&open_den.id())
            .await
            .unwrap()
            .is_none()
    );

    // Its own server's accounts find it, by its name or with & in front,
    // and not as a channel other servers can reach.
    for (name, reach, there) in [
        ("den", None, true),
        ("&den", None, true),
        ("den", Some(Reach::Local), true),
        ("#den", None, false),
        ("den", Some(Reach::Federated), false),
    ] {
        let RoomEvent::Channel {
            name: got, local, ..
        } = found(&mut ana, name, reach).await
        else {
            unreachable!()
        };
        assert_eq!(got.is_some(), there, "{name} {reach:?}");
        assert_eq!(local, there, "{name} {reach:?}");
    }

    // Kim's invite-only channel, also for example.org only, is on its
    // public list as Cabin.
    let cabin = RoomKey::random();
    let roster = kim_secret.sign_roster(&NextRoster::first(&cabin.id()).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: cabin.auth_key(),
        room: cabin.id(),
        roster,
        rules: None,
        federated: false,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    kim.open(&cabin, None).await;
    kim.ask(RoomRequest::ListChannel {
        room: cabin.id(),
        name: "Cabin".into(),
        description: None,
        signature: kim_secret.sign_admin_action(
            &kim.challenge,
            &cabin.id(),
            &hermod_proto::list_channel_action("Cabin", ""),
        ),
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::ChannelListed { .. }).then_some(()))
        .await;
    // And one channel that other servers can reach.
    all[0]
        .db
        .create_channel(
            "Lobby",
            ORG,
            &public::staff("Lobby", ORG, Reach::Federated),
            public::operator(&all[0].db).await,
            Reach::Federated,
        )
        .await
        .unwrap()
        .unwrap();

    // Ana, on example.org, is given all of its list, with what is for
    // example.org only marked.
    let entry = |name: &str, invite_only: bool, local: bool| ListedChannel {
        name: name.into(),
        description: None,
        invite_only,
        requests: invite_only,
        local,
    };
    ana.ask(RoomRequest::ChannelList { domain: None }).await;
    assert_eq!(
        ana.find(|e| match e {
            RoomEvent::ChannelList { channels, .. } => Some(channels),
            _ => None,
        })
        .await,
        [
            entry("Cabin", true, true),
            entry("Cellar", false, true),
            entry("Den", false, true),
            entry("Lobby", false, false),
        ]
    );
    // Sam, on example.net, is given the one channel that reaches it.
    sam.ask(RoomRequest::ChannelList {
        domain: Some(ORG.into()),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::ChannelList {
            domain: Some(ORG.into()),
            channels: vec![entry("Lobby", false, false)],
            more: false,
            problem: None,
        }
    );
    // What Sam's server is told of a channel for example.org only is
    // what it is told of a name nobody has, to the letter: looked up,
    // and asked to join.
    let nowhere = found(&mut sam, &channel_at("Nowhere", ORG), None).await;
    for name in ["Cellar", "cellar", "Cabin"] {
        let mut answer = found(&mut sam, &channel_at(name, ORG), None).await;
        if let RoomEvent::Channel { query, .. } = &mut answer {
            *query = channel_at("Nowhere", ORG);
        }
        assert_eq!(answer, nowhere, "{name}");
    }
    assert!(matches!(
        nowhere,
        RoomEvent::Channel {
            name: None,
            problem: None,
            ..
        }
    ));
    for name in ["Cabin", "Den", "Nowhere"] {
        assert_eq!(
            ask(&mut sam, &channel_at(name, ORG)).await,
            Ok(AskResult::NotListed),
            "{name}"
        );
    }
    // & names a channel on the asker's own server, never another's.
    sam.ask(RoomRequest::ChannelFind {
        name: format!("&Den@{ORG}"),
        reach: None,
    })
    .await;
    assert!(
        refused(&mut sam)
            .await
            .contains("has no server in its address")
    );

    // Sam does not get into either room with its key in hand, and is
    // answered as one who holds no key. A request to follow the public
    // list's ticket changes nothing.
    for held in [&key, &cabin] {
        assert_eq!(
            let_in(&mut sam, held, Some(ORG)).await,
            Err("You do not have access to that conversation.".into())
        );
    }
    // Ana, on example.org, gets in.
    ana.open(&key, None).await;
    // Neither is told that other servers can reach the channel.
    for person in [&mut kim, &mut ana] {
        while person.pull(Duration::from_millis(200)).await {}
        assert!(
            !person
                .room
                .iter()
                .any(|e| matches!(e, RoomEvent::ChannelOpen { .. }))
        );
        person.room.clear();
    }

    // Opening it to other servers moves it to the room its name gives
    // such a channel, under rules that no longer say it is for one
    // server only. Only an owner does that.
    let new_room = open_den.id();
    let moving = |by: &AccountSecret, challenge: &[u8], local_to: Option<&str>, open: bool| {
        RoomRequest::MoveChannel {
            room: room.clone(),
            new_room: new_room.clone(),
            auth_key: open_den.auth_key(),
            name: Some("Den".into()),
            policy: by.sign_policy(&rules(&new_room, 2, local_to)),
            version: 2,
            move_signature: by.sign_move(&room, &new_room, 2),
            epoch: 1,
            data: b"sealed move note".to_vec(),
            signature: by.sign_admin_action(challenge, &room, &format!("move {new_room}")),
            open,
        }
    };
    let request = moving(&ana_secret, &ana.challenge, None, true);
    ana.ask(request).await;
    assert!(refused(&mut ana).await.contains("Owner"));
    // Without saying that it opens, the room is not the channel's.
    let request = moving(&kim_secret, &kim.challenge, None, false);
    kim.ask(request).await;
    assert!(refused(&mut kim).await.contains("the one its name gives"));
    // Nor under rules that still keep it to one server.
    let request = moving(&kim_secret, &kim.challenge, Some(ORG), true);
    kim.ask(request).await;
    assert!(refused(&mut kim).await.contains("one server only"));
    assert!(all[0].db.channel_is_local(&room).await.unwrap());
    let request = moving(&kim_secret, &kim.challenge, None, true);
    kim.ask(request).await;
    for person in [&mut kim, &mut ana] {
        let went = person
            .find(|e| match e {
                RoomEvent::Moved { new_room, .. } => Some(new_room),
                _ => None,
            })
            .await;
        assert_eq!(went, new_room);
    }
    assert!(!all[0].db.channel_is_local(&new_room).await.unwrap());
    assert_eq!(
        all[0].db.find_channel("den", ORG, None).await.unwrap(),
        Some(("Den".into(), Reach::Federated))
    );
    // Its own accounts are told so when they open it.
    kim.open(&open_den, None).await;
    kim.find(|e| matches!(e, RoomEvent::ChannelOpen { .. }).then_some(()))
        .await;
    kim.start(&open_den).await;

    // Opened, it is not opened again, and stays open when it moves.
    let again = RoomKey::random();
    let mut policy = rules(&again.id(), 3, None);
    policy.private = true;
    kim.ask(RoomRequest::MoveChannel {
        room: new_room.clone(),
        new_room: again.id(),
        auth_key: again.auth_key(),
        name: None,
        policy: kim_secret.sign_policy(&policy),
        version: 3,
        move_signature: kim_secret.sign_move(&new_room, &again.id(), 3),
        epoch: 1,
        data: b"sealed move note".to_vec(),
        signature: kim_secret.sign_admin_action(
            &kim.challenge,
            &new_room,
            &format!("move {}", again.id()),
        ),
        open: true,
    })
    .await;
    assert!(refused(&mut kim).await.contains("already"));

    // Now Sam's server finds it, lists it, and Sam gets in.
    let RoomEvent::Channel { name, local, .. } =
        found(&mut sam, &channel_at("den", ORG), None).await
    else {
        unreachable!()
    };
    assert_eq!((name, local), (Some(channel_at("Den", ORG)), false));
    assert_eq!(let_in(&mut sam, &open_den, Some(ORG)).await, Ok(()));
    // A link to the room it left opens nothing for an account of
    // another server.
    assert_eq!(
        let_in(&mut sam, &key, Some(ORG)).await,
        Err("You do not have access to that conversation.".into())
    );
}

/// A server that talks to no other makes no channel for other servers.
#[tokio::test]
async fn a_server_that_does_not_federate_makes_channels_for_itself_only() {
    use hermod_proto::Reach;
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let all = servers(&[ORG], |_, federation| federation.enabled = false).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::with_keys(&all[0], "Kim").await;
    for (name, federated) in [("#Lobby", false), ("Lobby", true)] {
        let room = RoomKey::for_channel("Lobby", ORG, Reach::Federated).id();
        let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
            address: kim.address.clone(),
            key: kim_secret.identity_key(),
            level: Level::Owner,
        }]));
        kim.ask(RoomRequest::ChannelCreate {
            name: name.into(),
            roster,
            rules: None,
            federated,
        })
        .await;
        assert!(
            refused(&mut kim)
                .await
                .contains("does not talk to other servers"),
            "{name}"
        );
    }
    let key = RoomKey::random();
    let roster = kim_secret.sign_roster(&NextRoster::first(&key.id()).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: key.auth_key(),
        room: key.id(),
        roster,
        rules: None,
        federated: true,
    })
    .await;
    assert!(
        refused(&mut kim)
            .await
            .contains("does not talk to other servers")
    );
}

/// What the server says next of the account being local to it.
///
/// The server checks every connection now and then, and one that logs
/// in meanwhile can be told that its account is not local before its
/// welcome, which then leaves that out. That word is no answer: until a
/// connection was first told its account is local, it is passed over.
async fn told_local(person: &mut Person) -> (bool, bool) {
    loop {
        let word = person
            .wait(|m| match m {
                ServerMessage::LocalAccount { on, locked } => Some((on, locked)),
                _ => None,
            })
            .await;
        if word == (false, false) && !person.told_local {
            continue;
        }
        person.told_local |= word.0;
        return word;
    }
}

/// The next room this person is told cannot be reached, with the server
/// it is on and why.
async fn out_of_reach(person: &mut Person) -> (String, String, LookupProblem) {
    person
        .find(|e| match e {
            RoomEvent::Unreachable { room, hub, problem } => Some((room, hub, problem)),
            _ => None,
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_local_to_its_server_reaches_no_other_server() {
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    use hermod_proto::{AdminRequest, Reach};
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    org.db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(org, "Kim").await;
    let (mut ana, _) = Person::member(org, "Ana").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let mut phone = Person::login(org, "Kim", "kim-phone").await;
    let local = LookupProblem::LocalAccount;
    let owner = |room: &str| {
        kim_secret.sign_roster(&NextRoster::first(room).roster(vec![Admin {
            address: hermod_proto::address_key("Kim", ORG),
            key: kim_secret.identity_key(),
            level: Level::Owner,
        }]))
    };

    // A conversation on Sam's server, one on Kim's that Sam's server
    // follows, and one on Kim's with nobody from elsewhere.
    let (far, near, home) = (RoomKey::random(), RoomKey::random(), RoomKey::random());
    groups::pair(&mut sam, &mut kim, &far).await;
    groups::pair(&mut kim, &mut sam, &near).await;
    groups::pair(&mut kim, &mut ana, &home).await;

    // A public channel other servers can reach, and one on this server
    // only.
    let lobby = RoomKey::for_channel("Lobby", ORG, Reach::Federated);
    let den = RoomKey::for_channel("Den", ORG, Reach::Local);
    for (name, key, federated) in [("Lobby", &lobby, true), ("Den", &den, false)] {
        kim.ask(RoomRequest::ChannelCreate {
            federated,
            name: name.into(),
            roster: owner(&key.id()),
            rules: None,
        })
        .await;
        kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
            .await;
        kim.open(key, None).await;
        kim.start(key).await;
    }

    // Kim makes the account local. Every device of hers is told, and
    // what other servers can reach is closed for her: the conversation
    // at Sam's server, the one Sam's server follows, and the channel.
    kim.send(ClientMessage::SetLocalAccount { on: true }).await;
    assert_eq!(told_local(&mut kim).await, (true, false));
    assert_eq!(told_local(&mut phone).await, (true, false));
    let mut closed = Vec::new();
    for _ in 0..3 {
        closed.push(out_of_reach(&mut kim).await);
    }
    closed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut expected = vec![
        (far.id(), NET.to_string(), local),
        (near.id(), ORG.to_string(), local),
        (lobby.id(), ORG.to_string(), local),
    ];
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(closed, expected);
    // What stays on her server goes on: the conversation with Ana, and
    // the channel on this server only.
    ana.say(&home, 2, b"still here", b"t1").await;
    assert_eq!(kim.hears().await.1, b"still here");
    kim.say(&den, 1, b"in the den", b"t2").await;
    assert_eq!(kim.history(&den, 1).await.len(), 1);
    // A confirmed pair does not let a third account make a local
    // conversation reachable. In a room still being prepared, the
    // first remote open puts the local account out before delivery.
    assert_eq!(
        let_in(&mut sam, &home, Some(ORG)).await,
        Err(NO_ACCESS.into())
    );
    assert!(org.db.room_followers(&home.id()).await.unwrap().is_empty());
    let together = RoomKey::random();
    let (sub, _, _) = kim.open_bare(&together, None).await;
    groups::pair_with_departure(&mut ana, &mut sam, &together, Some(sub)).await;
    assert_eq!(
        out_of_reach(&mut kim).await,
        (together.id(), ORG.to_string(), local)
    );
    ana.say(&together, 2, b"where did she go", b"t3").await;
    assert_eq!(sam.hears().await.1, b"where did she go");
    // Once the pair exists even a valid proof for this room key is
    // insufficient. No information about the confirmed contact leaks.
    assert_eq!(
        let_in(&mut kim, &together, None).await,
        Err(NO_ACCESS.into())
    );

    // Nothing of hers goes to another server: a lookup, a note, a
    // channel looked for, a public list, a request to join.
    kim.ask(RoomRequest::Directory {
        name: at("Sam", NET),
        fresh: false,
        log_size: None,
    })
    .await;
    assert!(matches!(
        kim.event().await,
        RoomEvent::DirectoryEntry {
            identity: None,
            problem: Some(LookupProblem::LocalAccount),
            ..
        }
    ));
    match kim.deliver(&at("Sam", NET), b"sealed").await {
        RoomEvent::Error { message, .. } => assert_eq!(
            message,
            format!("Your account is local to {ORG}, so it cannot reach Sam@{NET}.")
        ),
        other => panic!("{other:?}"),
    }
    sam.no_note().await;
    kim.ask(RoomRequest::ChannelFind {
        name: channel_at("Lobby", NET),
        reach: None,
    })
    .await;
    assert!(matches!(
        kim.event().await,
        RoomEvent::Channel {
            name: None,
            problem: Some(LookupProblem::LocalAccount),
            ..
        }
    ));
    kim.ask(RoomRequest::ChannelList {
        domain: Some(NET.into()),
    })
    .await;
    assert!(matches!(
        kim.event().await,
        RoomEvent::ChannelList { problem: Some(LookupProblem::LocalAccount), channels, .. } if channels.is_empty()
    ));
    kim.ask(RoomRequest::AskToJoin {
        name: channel_at("Lobby", NET),
        token: hermod_proto::RequestToken::random(),
    })
    .await;
    assert!(matches!(
        kim.event().await,
        RoomEvent::Asked {
            result: None,
            problem: Some(LookupProblem::LocalAccount),
            ..
        }
    ));
    // No room that another server can reach opens for her, on her own
    // server or elsewhere, and she makes no channel that one can reach.
    kim.rebind(&near).await;
    for (key, hub) in [(&far, Some(NET)), (&near, None), (&lobby, None)] {
        kim.ask_open(key, hub).await;
        assert_eq!(
            out_of_reach(&mut kim).await,
            (key.id(), hub.unwrap_or(ORG).to_string(), local)
        );
    }
    let no_reach = format!(
        "Your account is local to {ORG}, so it cannot be in a channel that other servers can reach."
    );
    kim.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Plaza".into(),
        roster: owner(&RoomKey::for_channel("Plaza", ORG, Reach::Federated).id()),
        rules: None,
    })
    .await;
    assert_eq!(refused(&mut kim).await, no_reach);
    let private = RoomKey::random();
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: private.auth_key(),
        federated: true,
        room: private.id(),
        roster: owner(&private.id()),
        rules: None,
    })
    .await;
    assert_eq!(refused(&mut kim).await, no_reach);
    // Nor is she put on the staff of one by someone else: the staff
    // list goes to the servers that reach the channel, and names her.
    let not_on_staff = format!(
        "The account of Kim is local to {ORG}, so it cannot be on the staff of a channel that other servers can reach."
    );
    ana.ask(RoomRequest::ChannelCreate {
        federated: true,
        name: "Plaza".into(),
        roster: owner(&RoomKey::for_channel("Plaza", ORG, Reach::Federated).id()),
        rules: None,
    })
    .await;
    assert_eq!(refused(&mut ana).await, not_on_staff);
    ana.ask(RoomRequest::PrivateChannelCreate {
        auth_key: private.auth_key(),
        federated: true,
        room: private.id(),
        roster: owner(&private.id()),
        rules: None,
    })
    .await;
    assert_eq!(refused(&mut ana).await, not_on_staff);
    // An invite-only channel for this server's people is hers to make.
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: private.auth_key(),
        federated: false,
        room: private.id(),
        roster: owner(&private.id()),
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;

    // From Sam's server she is an account that is not there: a lookup
    // finds nobody and names no problem, and a note is refused as one
    // for nobody is.
    sam.ask(RoomRequest::Directory {
        name: at("Kim", ORG),
        fresh: false,
        log_size: None,
    })
    .await;
    // What Sam heard of his rooms before is dropped on the way.
    let found = sam
        .find(|e| match e {
            RoomEvent::DirectoryEntry {
                name,
                identity,
                problem,
                ..
            } => Some((name, identity, problem)),
            _ => None,
        })
        .await;
    assert_eq!(found.0, at("Kim", ORG));
    assert!(found.1.is_none() && found.2.is_none());
    let (to_kim, to_nobody) = (
        sam.deliver(&at("Kim", ORG), b"x").await,
        sam.deliver(&at("Bob", ORG), b"x").await,
    );
    match (to_kim, to_nobody) {
        (
            RoomEvent::Error { message: kim, .. },
            RoomEvent::Error {
                message: nobody, ..
            },
        ) => {
            assert_eq!(kim, format!("Could not send that to Kim@{ORG}."));
            assert_eq!(kim.replace("Kim", "Bob"), nobody);
        }
        other => panic!("{other:?}"),
    }
    kim.no_note().await;

    // She lets the account reach other servers again: she looks Sam up
    // and opens the conversation at his server.
    kim.send(ClientMessage::SetLocalAccount { on: false }).await;
    assert_eq!(told_local(&mut kim).await, (false, false));
    assert_eq!(told_local(&mut phone).await, (false, false));
    kim.ask(RoomRequest::Directory {
        name: at("Sam", NET),
        fresh: false,
        log_size: None,
    })
    .await;
    assert!(matches!(
        kim.event().await,
        RoomEvent::DirectoryEntry { problem: None, .. }
    ));
    kim.rebind(&far).await;
    kim.open_bare(&far, Some(NET)).await;
    kim.open(&lobby, None).await;

    // Only admins and owners set it for someone else, not for
    // themselves, and it is on the staff's record.
    org.db.set_admin("Kim", false).await.unwrap();
    org.db.set_admin("Ana", true).await.unwrap();
    org.db.set_moderator("Sam", true).await.unwrap();
    let mut admin = Person::login(org, "Ana", "staff-device").await;
    let mut moderator = Person::login(org, "Sam", "staff-device").await;
    let set = |name: &str, local| AdminRequest::SetLocalAccount {
        name: name.into(),
        local,
    };
    assert_eq!(
        staff_asks(&mut moderator, set("Kim", true)).await,
        "Only server Admins and Owners can do that."
    );
    assert_eq!(
        staff_asks(&mut admin, set("Ana", true)).await,
        "Change this for your own account in your app, with Local to this server."
    );
    assert_eq!(
        staff_asks(&mut admin, set("Nobody", true)).await,
        "No account named Nobody."
    );
    let done = staff_asks(&mut admin, set("kim", true)).await;
    assert!(
        done.starts_with(&format!("Kim is local to {ORG} now.")),
        "{done}"
    );
    assert_eq!(told_local(&mut kim).await, (true, true));
    assert_eq!(told_local(&mut phone).await, (true, true));
    let mut closed = vec![out_of_reach(&mut kim).await, out_of_reach(&mut kim).await];
    closed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut expected = vec![
        (far.id(), NET.to_string(), local),
        (lobby.id(), ORG.to_string(), local),
    ];
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(closed, expected);
    let record = org.db.audit_about(&at("Kim", ORG), 10).await.unwrap();
    assert!(
        record
            .iter()
            .any(|e| e.admin == at("Ana", ORG)
                && e.action == hermod_server::actions::did::MADE_LOCAL),
        "{record:?}"
    );
    // Kim cannot undo what the admins set, and is told why.
    kim.send(ClientMessage::SetLocalAccount { on: false }).await;
    assert_eq!(
        kim.error().await,
        format!(
            "The Admins of {ORG} made this account local to the server. Only they can change that."
        )
    );
    assert_eq!(
        staff_asks(&mut admin, set("Kim", true)).await,
        format!("Kim is already local to {ORG}, set by the Admins.")
    );
    kim.ask_open(&far, Some(NET)).await;
    assert_eq!(out_of_reach(&mut kim).await.2, local);

    // The admin lets her reach other servers again; after that the
    // setting is hers once more.
    let done = staff_asks(&mut admin, set("Kim", false)).await;
    assert!(
        done.starts_with("Kim can reach other servers again"),
        "{done}"
    );
    assert_eq!(told_local(&mut kim).await, (false, false));
    assert_eq!(told_local(&mut phone).await, (false, false));
    assert_eq!(
        staff_asks(&mut admin, set("Kim", false)).await,
        "Kim can reach other servers already."
    );
    kim.send(ClientMessage::SetLocalAccount { on: true }).await;
    assert_eq!(told_local(&mut kim).await, (true, false));
    assert_eq!(told_local(&mut phone).await, (true, false));

    // A device that logs in while the account is local is told so.
    let mut tablet = Person::login(org, "Kim", "kim-tablet").await;
    assert_eq!(told_local(&mut tablet).await, (true, false));

    // From the command line, an account the person made local is locked
    // by the admins, and her devices hear of it while the server runs.
    let operator = hermod_server::actions::By::operator(ORG);
    let done = hermod_server::actions::set_local(&org.db, operator, "Kim", true)
        .await
        .unwrap()
        .unwrap();
    assert!(done.starts_with(&format!("Kim is local to {ORG} now.")));
    assert_eq!(told_local(&mut kim).await, (true, true));
    assert_eq!(told_local(&mut phone).await, (true, true));
    hermod_server::actions::set_local(&org.db, operator, "Kim", false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(told_local(&mut kim).await, (false, false));
    let record = org.db.audit_about(&at("Kim", ORG), 10).await.unwrap();
    assert!(
        record
            .iter()
            .any(|e| e.action == hermod_server::actions::did::MADE_FEDERATED),
        "{record:?}"
    );
}

/// An owner makes a pairing ticket in an app, which sends the server
/// only the ticket's hash, and the other server's operator uses it.
#[tokio::test]
async fn an_owner_makes_a_pairing_ticket_in_an_app() {
    use hermod_proto::AdminRequest;
    use hermod_proto::federation::PairingTicket;
    use hermod_server::config::FederationMode;
    use hermod_server::federation::{Federation, pair_with};
    const QUIET: &str = "quiet.hermod.test";
    let all = servers(&[ORG, NET, QUIET], |domain, section| {
        if domain == QUIET {
            section.enabled = false;
        } else {
            section.mode = FederationMode::Allowlist;
        }
    })
    .await;
    let (org, net, quiet) = (&all[0], &all[1], &all[2]);
    org.db.set_owner("Kim", true).await.unwrap();
    org.db.set_admin("Sam", true).await.unwrap();
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut sam = Person::login(org, "Sam", "sam-device").await;

    // The device makes the ticket. The server gets its hash.
    let ticket = hermod_proto::JoinTicket::random();
    let ask = |expires_in| {
        ClientMessage::Admin(AdminRequest::PairTicket {
            hash: ticket.hash().to_vec(),
            expires_in,
        })
    };
    // An admin who is not an owner makes none.
    sam.send(ask(None)).await;
    assert_eq!(sam.error().await, "Only server Owners can do that.");
    // Nor does an owner make one that lasts too short or too long.
    for seconds in [30, 86_401] {
        kim.send(ask(Some(seconds))).await;
        assert_eq!(
            kim.error().await,
            "A pairing ticket lasts at least 1 minute and at most 24 hours."
        );
    }
    assert!(org.db.audit_list(0).await.unwrap().is_empty());
    kim.send(ask(Some(600))).await;
    let (hash, expires_at) = kim
        .wait(|m| match m {
            ServerMessage::PairTicketCreated { hash, expires_at } => Some((hash, expires_at)),
            _ => None,
        })
        .await;
    assert_eq!(hash, ticket.hash());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        (now + 590..=now + 600).contains(&expires_at),
        "{expires_at}"
    );

    // The other server's operator uses it.
    let net_fed = Federation::open(&net.db, &net.config).await.unwrap();
    let pairing = PairingTicket {
        domain: ORG.into(),
        ticket,
    };
    let paired = pair_with(&net.db, &net_fed, &pairing, "operator").await;
    assert_eq!(paired.unwrap(), Ok(()));
    assert_eq!(org.db.federation_policy().await.unwrap().0, [NET]);
    assert_eq!(net.db.federation_policy().await.unwrap().0, [ORG]);
    // The owners who are logged in are told. An admin is not.
    let told = format!(
        "{NET} used a pairing ticket: it is on this server's allow list. The pairing is complete when {NET} has checked this server's answer."
    );
    kim.wait(|m| matches!(m, ServerMessage::Notice { message } if message == told).then_some(()))
        .await;
    // The record names the owner, twice.
    let record: Vec<String> = org
        .db
        .audit_list(0)
        .await
        .unwrap()
        .iter()
        .map(|e| format!("{} {} {}", e.admin, e.action, e.about))
        .collect();
    assert_eq!(
        record,
        [
            format!("Kim@{ORG} made a pairing ticket for {ORG}"),
            format!("Kim@{ORG} paired this server with {NET}"),
        ]
    );
    // The two servers' people find each other now.
    sam.ask(RoomRequest::Directory {
        name: format!("Kim@{NET}"),
        fresh: false,
        log_size: None,
    })
    .await;
    let problem = sam
        .find(|e| match e {
            RoomEvent::DirectoryEntry { problem, .. } => Some(problem),
            _ => None,
        })
        .await;
    assert_ne!(problem, Some(LookupProblem::NotFederating));

    // A server whose federation is off makes no pairing ticket.
    quiet.db.set_owner("Ana", true).await.unwrap();
    let mut ana = Person::login(quiet, "Ana", "ana-device").await;
    ana.send(ClientMessage::Admin(AdminRequest::PairTicket {
        hash: hermod_proto::JoinTicket::random().hash().to_vec(),
        expires_in: None,
    }))
    .await;
    assert_eq!(
        ana.error().await,
        "Federation is off on this server, so it cannot be paired with another server."
    );
    assert!(quiet.db.audit_list(0).await.unwrap().is_empty());
}

/// A room's id follows from a public channel's name, so an account of
/// another server can ask for the room of a channel on one server only
/// by guessing the name. It is told the same whether the channel is
/// there or not, and the same as for a room it holds no key to: this
/// server starts no room for another server's account. Nor does that
/// account's server follow the room, before the channel is made or
/// after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_servers_account_cannot_tell_a_local_channel_from_no_channel() {
    use hermod_proto::Reach;
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    all[0].db.set_admin("Kim", true).await.unwrap();
    let (mut kim, kim_secret) = Person::member(&all[0], "Kim").await;
    let mut sam = Person::login(&all[1], "Sam", "sam-device").await;
    let key = RoomKey::for_channel("Crew", ORG, Reach::Local);
    let room = key.id();
    let followers = async |room: &str| all[0].db.room_followers(room).await.unwrap();

    // Nothing has the name yet, and nothing has this other one.
    let nothing = RoomKey::for_channel("Cellar", ORG, Reach::Local);
    for key in [&key, &nothing, &RoomKey::random()] {
        assert_eq!(
            let_in(&mut sam, key, Some(ORG)).await,
            Err(NO_ACCESS.into())
        );
        assert!(followers(&key.id()).await.is_empty());
        assert!(all[0].db.room_epoch(&key.id()).await.unwrap().is_none());
    }

    // Kim makes &Crew, and talks in it.
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::ChannelCreate {
        name: "Crew".into(),
        roster,
        rules: None,
        federated: false,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Channel { created: true, .. }).then_some(()))
        .await;
    kim.open_bare(&key, None).await;
    kim.start(&key).await;
    kim.say(&key, 1, b"sealed", b"token").await;
    kim.find(|e| matches!(e, RoomEvent::Message { .. }).then_some(()))
        .await;

    // Sam is told what he was told before, for the name a channel has
    // and for the name nothing has.
    for key in [&key, &nothing] {
        assert_eq!(
            let_in(&mut sam, key, Some(ORG)).await,
            Err(NO_ACCESS.into())
        );
        assert!(followers(&key.id()).await.is_empty());
    }
    // Kim's own server opens a room nothing has for her, as before.
    assert_eq!(let_in(&mut kim, &RoomKey::random(), None).await, Ok(()));
}

/// When a guest's pass ends, the guest's server follows the channel no
/// more if the guest was the only one of its people in it: it is sent
/// nothing of what the channel keeps from then on.
#[tokio::test]
async fn a_guests_server_follows_the_channel_no_more_when_the_pass_ends() {
    use hermod_proto::JoinTicket;
    use hermod_proto::moderation::{Admin, Level, NextRoster};
    let all = servers(&[ORG, NET], |_, _| {}).await;
    let (mut kim, kim_secret) = Person::with_keys(&all[0], "Kim").await;
    let (mut bo, bo_secret) = Person::with_keys(&all[1], "Sam").await;
    let key = RoomKey::random();
    let room = key.id();
    let roster = kim_secret.sign_roster(&NextRoster::first(&room).roster(vec![Admin {
        address: kim.address.clone(),
        key: kim_secret.identity_key(),
        level: Level::Owner,
    }]));
    kim.ask(RoomRequest::PrivateChannelCreate {
        auth_key: key.auth_key(),
        federated: true,
        room: room.clone(),
        roster,
        rules: None,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::PrivateChannel { .. }).then_some(()))
        .await;
    kim.open(&key, None).await;
    let pass = JoinTicket::random();
    kim.ask(staff_signed(
        &kim_secret,
        &kim.address,
        RoomRequest::CreateTicket {
            room: room.clone(),
            hash: pass.hash().to_vec(),
            key: pass.key(),
            label: None,
            expires_in: None,
            uses: Some(1),
            guest: Some(2),
            listener: false,
            made: 0,
            signature: Vec::new(),
        },
    ))
    .await;
    kim.find(|e| matches!(e, RoomEvent::TicketCreated { .. }).then_some(()))
        .await;
    let at = unix_now();
    while bo.challenge.is_empty() {
        assert!(bo.pull(WAIT).await, "no challenge");
    }
    bo.ask(RoomRequest::Open {
        room: room.clone(),
        hub: Some(ORG.into()),
        at: Some(at),
        auth_key: key.auth_key(),
        proof: key.prove_remote(&bo.challenge, ORG, &bo.address, at),
        watch: None,
        accept: Some(
            bo_secret.sign_join_accept(
                &room,
                &bo.address,
                &pass,
                2,
                false,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            ),
        ),
        keep: None,
    })
    .await;
    bo.find(|e| matches!(e, RoomEvent::Opened { .. }).then_some(()))
        .await;
    let followers = || async { all[0].db.room_followers(&room).await.unwrap() };
    assert_eq!(followers().await, [NET]);

    bo.find(|e| matches!(e, RoomEvent::GuestEnded { .. }).then_some(()))
        .await;
    settles("example.net follows the channel no more", || async {
        followers().await.is_empty()
    })
    .await;
}

/// A device that joins a room on another server sends its hand-off key
/// through its own server; a member's device at the hub is asked to
/// hand it history and does; the bundle comes back the same way, and
/// waits at the hub for the joiner if it is away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_followers_joiner_gets_its_history_bundle() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let [mut kim, mut bo] = Person::phones(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let key = RoomKey::random();
    let room = key.id();
    let (_, _, mut group) = groups::pair(&mut kim, &mut sam, &key).await;

    let asked = |e: RoomEvent| match e {
        RoomEvent::Due {
            id,
            carry: true,
            due: Due::History { address, .. },
            ..
        } => Some((id, address)),
        _ => None,
    };
    let bundle = |e: RoomEvent| match e {
        RoomEvent::HistoryBundle { due, data, .. } => Some((due, data)),
        _ => None,
    };

    // A key in someone else's name is refused at the hub.
    group.review(&mut sam, &kim, &key).await;
    let first = sam.handoff(&key);
    let mut forged = first.clone();
    forged.address = at("Kim", ORG);
    sam.ask(RoomRequest::HistoryKey {
        room: room.clone(),
        key: forged,
    })
    .await;
    let refused = loop {
        if let RoomEvent::Error { message, .. } = sam.event().await {
            break message;
        }
    };
    assert_eq!(refused, "That hand-off key is not for this device here.");

    sam.ask(RoomRequest::HistoryKey {
        room: room.clone(),
        key: first,
    })
    .await;
    let (due, address) = kim.find(asked).await;
    assert_eq!(address, sam.address);
    kim.ask(RoomRequest::HistoryBundle {
        room: room.clone(),
        due,
        leaf: 1,
        part: 0,
        parts: 1,
        data: b"sealed for sam".to_vec(),
    })
    .await;
    assert_eq!(sam.find(bundle).await, (due, b"sealed for sam".to_vec()));

    // The keys opened nothing: Sam's device sends a new key, and the
    // bundle comes while it is away. It gets it when it opens the room
    // again.
    sam.ask(RoomRequest::HistoryBundleBad {
        room: room.clone(),
        due,
    })
    .await;
    let retry = sam.handoff(&key);
    sam.ask(RoomRequest::HistoryKey {
        room: room.clone(),
        key: retry,
    })
    .await;
    // Kim's device sent the first: with nobody else in the room, the
    // second waits for someone. Kim's phone comes and is asked.
    bo.bind(ORG, &group.position.group).await;
    bo.open_bare(&key, None).await;
    group.join(&mut bo, &key).await;

    let (second, _) = bo.find(asked).await;
    assert_ne!(second, due);
    let offline = sam.unplug();
    bo.find(|e| matches!(e,RoomEvent::Left{room:left,..} if left==room).then_some(()))
        .await;
    bo.ask(RoomRequest::HistoryBundle {
        room: room.clone(),
        due: second,
        leaf: 1,
        part: 0,
        parts: 1,
        data: b"again".to_vec(),
    })
    .await;
    let mut sam = Person::resume(net, "Sam", offline).await;
    sam.rebind(&key).await;
    sam.open_bare(&key, Some(ORG)).await;
    assert_eq!(sam.find(bundle).await, (second, b"again".to_vec()));
}

/// What one server gives of another's account carries the other server's
/// key log proof as it came, with the keys to check its head against.
/// A device that kept a head of that log gets the proof from it, though
/// its server kept an answer with another head, and can ask whether two
/// heads of that log are of one log.
#[tokio::test]
async fn key_log_proofs_cross_servers_as_they_came() {
    use hermod_proto::keylog;
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, kim_keys) = Person::with_keys(net, "Kim").await;
    let (mut sam, _) = Person::with_keys(org, "Sam").await;
    let address = at("kim", NET);
    let list = |version: u64| {
        kim_keys.sign_device_list(
            &address,
            version,
            vec![hermod_proto::keys::DeviceEntry {
                device: "kim-device".into(),
                key: vec![version as u8; 32],
            }],
        )
    };
    let publish = async |kim: &mut Person, version| {
        kim.send(ClientMessage::SetDeviceList {
            list: list(version),
        })
        .await;
        kim.wait(|m| {
            matches!(m, ServerMessage::Devices { device_list: Some(l), .. } if l == list(version))
                .then_some(())
        })
        .await;
    };
    publish(&mut kim, 1).await;
    let lookup = |log_size| RoomRequest::Directory {
        name: at("kim", NET),
        fresh: false,
        log_size,
    };
    let checked = |event, known: Option<&keylog::KnownLog>| match event {
        RoomEvent::DirectoryEntry {
            identity: Some(identity),
            device_list,
            server_keys,
            log: Some(log),
            ..
        } => log.check(
            NET,
            &address,
            &identity,
            device_list.as_ref(),
            &server_keys,
            known,
        ),
        other => panic!("{other:?}"),
    };

    sam.ask(lookup(None)).await;
    let known = checked(sam.event().await, None).expect("it checks out");
    // The start, Kim's keys and her first list.
    assert_eq!(known.head.size, 4);

    // Kim's list changes. Sam's server still has the answer with the old
    // head, which does for a device that kept that head...
    publish(&mut kim, 2).await;
    sam.ask(lookup(Some(known.head.size))).await;
    let same = checked(sam.event().await, Some(&known)).expect("the same head");
    assert_eq!(same.head, known.head);
    // ...but not for one that kept another: it is asked again, and the
    // proof grows from that one's head.
    sam.ask(lookup(Some(2))).await;
    let RoomEvent::DirectoryEntry { log: Some(log), .. } = sam.event().await else {
        panic!()
    };
    assert_eq!(log.head.size, 5, "Kim's second list is logged");
    assert!(log.start.is_none() && !log.consistency.is_empty());
    sam.ask(lookup(Some(known.head.size))).await;
    let newer = checked(sam.event().await, Some(&known)).expect("the log grew");
    assert_eq!(newer.head.size, 5);

    // Two heads of Kim's server's log, asked through Sam's server.
    sam.ask(RoomRequest::LogConsistency {
        domain: NET.into(),
        sizes: vec![known.head.size],
    })
    .await;
    let RoomEvent::LogConsistency {
        head: Some(head),
        proofs,
        problem: None,
        ..
    } = sam.event().await
    else {
        panic!()
    };
    assert!(keylog::consistent(&known.head, &head, &proofs[0]));
    // A server that cannot be asked says why.
    sam.ask(RoomRequest::LogConsistency {
        domain: COM.into(),
        sizes: vec![1],
    })
    .await;
    assert!(matches!(
        sam.event().await,
        RoomEvent::LogConsistency {
            head: None,
            problem: Some(LookupProblem::Unreachable),
            ..
        }
    ));
}
