//! Two real servers on local ports, under `.test` names, each with
//! WebSocket clients logged in as the apps are: what people on one
//! server can do with people on the other.

use std::collections::VecDeque;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use heimdall_e2ee::{AccountSecret, RoomKey};
use heimdall_proto::{
    BlockTarget, ClientMessage, LookupProblem, PROTOCOL_VERSION, RoomEvent, RoomRequest,
    ServerMessage,
};
use heimdall_server::config::FederationSection;
use heimdall_server::db::Db;
use heimdall_server::{Config, serve_with};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

const ORG: &str = "example.org.heimdall.test";
const NET: &str = "example.net.heimdall.test";
/// A server nothing listens at.
const COM: &str = "example.com.heimdall.test";
const PASSWORD: &str = "test password";
const WAIT: Duration = Duration::from_secs(5);

/// A running server.
struct Server {
    domain: &'static str,
    url: String,
    db: Db,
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
            federation,
            ..Config::default()
        };
        let db = Db::open_in_memory().await.unwrap();
        for name in ["Kim", "Sam", "Ana"] {
            db.create_user(name, PASSWORD).await.unwrap();
        }
        let url = format!("ws://{}/ws", listener.local_addr().unwrap());
        let task = tokio::spawn({
            let db = db.clone();
            async move {
                serve_with(listener, config, db, None).await.unwrap();
            }
        });
        started.push(Server {
            domain: domains[n],
            url,
            db,
            task,
        });
    }
    started
}

/// Someone logged in, keeping what arrived while the test waited for
/// something else.
struct Person {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    account: VecDeque<ServerMessage>,
    room: VecDeque<RoomEvent>,
    /// What the server gave this connection to sign with.
    challenge: Vec<u8>,
    /// The account's address, as addresses are compared.
    address: String,
}

impl Person {
    /// Logs in as `name` on `server` with device `device`.
    async fn login(server: &Server, name: &str, device: &str) -> Person {
        let (ws, _) = connect_async(&server.url).await.unwrap();
        let mut person = Person {
            ws,
            account: VecDeque::new(),
            room: VecDeque::new(),
            challenge: Vec::new(),
            address: heimdall_proto::address_key(name, server.domain),
        };
        let (client, request) = heimdall_opaque::login_start(PASSWORD).unwrap();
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
        assert!(matches!(person.next().await, ServerMessage::Welcome { .. }));
        person
    }

    /// Logs in and publishes keys for the account, as its first device
    /// does.
    async fn with_keys(server: &Server, name: &str) -> (Person, AccountSecret) {
        let device = format!("{}-device", name.to_lowercase());
        let mut person = Person::login(server, name, &device).await;
        let secret = AccountSecret::generate();
        person
            .send(ClientMessage::SetIdentity {
                identity: secret.identity_info(),
                replace: false,
                device: None,
                device_list: None,
            })
            .await;
        person
            .wait(|m| matches!(m, ServerMessage::Devices { .. }).then_some(()))
            .await;
        (person, secret)
    }

    async fn send(&mut self, msg: ClientMessage) {
        self.ws
            .send(Message::Text(msg.to_json().into()))
            .await
            .unwrap();
    }

    async fn ask(&mut self, request: RoomRequest) {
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
                    other => self.account.push_back(other),
                },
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

    /// The sealed notes in the next inbox message.
    async fn notes(&mut self) -> Vec<Vec<u8>> {
        self.wait(|m| match m {
            ServerMessage::Inbox { items } => Some(items.into_iter().map(|i| i.data).collect()),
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
    }

    /// Asks to open the room of `key`: on this person's own server, or
    /// through it on `hub`.
    async fn ask_open(&mut self, key: &RoomKey, hub: Option<&str>) {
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
            },
            Some(hub) => {
                let at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                RoomRequest::Open {
                    room: key.id(),
                    hub: Some(hub.into()),
                    at: Some(at),
                    auth_key: key.auth_key(),
                    proof: key.prove_remote(&self.challenge, hub, &self.address, at),
                    watch: None,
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

    /// Sends a sealed text message that `token` deletes.
    async fn say(&mut self, key: &RoomKey, data: &[u8], token: &[u8]) {
        use sha2::Digest;
        self.ask(RoomRequest::Message {
            room: key.id(),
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

    /// What this person's server keeps of the room, as (number, data).
    async fn history(&mut self, key: &RoomKey) -> Vec<(u64, Vec<u8>)> {
        self.ask(RoomRequest::History {
            room: key.id(),
            after: 0,
            limit: 50,
        })
        .await;
        self.find(|e| match e {
            RoomEvent::History { messages, .. } => {
                Some(messages.into_iter().map(|m| (m.seq, m.data)).collect())
            }
            _ => None,
        })
        .await
    }

    /// Leaves a note and gives what the server says of it.
    async fn deliver(&mut self, to: &str, data: &[u8]) -> RoomEvent {
        self.ask(RoomRequest::Deliver {
            to: to.into(),
            data: data.to_vec(),
        })
        .await;
        self.event().await
    }
}

fn at(name: &str, domain: &str) -> String {
    format!("{name}@{domain}")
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
    })
    .await;
    assert!(matches!(
        sam.event().await,
        RoomEvent::DirectoryEntry { name, identity: Some(identity), problem: None, .. }
            if name == "Sam" && identity == sam_keys.identity_info()
    ));

    // Public channels are found the same way.
    net.db
        .create_channel("Book Club", NET, None, None)
        .await
        .unwrap()
        .unwrap();
    sam.ask(RoomRequest::ChannelFind {
        name: at("book club", NET),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::Channel {
            query: at("book club", NET),
            name: Some(at("Book Club", NET)),
            created: false,
            problem: None,
        }
    );
    sam.ask(RoomRequest::ChannelFind {
        name: at("Nothing", COM),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::Channel {
            query: at("Nothing", COM),
            name: None,
            created: false,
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
    let sam_key = heimdall_proto::address_key("Sam", ORG);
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
    assert_eq!(lists.0, [heimdall_proto::address_key("Ana", NET)]);
    assert_eq!(
        near.deliver("Kim", b"from next door").await,
        RoomEvent::Delivered { to: "Kim".into() }
    );
    kim.no_note().await;
}

#[tokio::test]
async fn servers_that_do_not_federate_say_so() {
    // example.org blocks example.net; a third server has federation off.
    let all = servers(
        &[ORG, NET, "quiet.heimdall.test"],
        |domain, section| match domain {
            ORG => section.block = vec![NET.into()],
            "quiet.heimdall.test" => section.enabled = false,
            _ => {}
        },
    )
    .await;
    let (org, net, quiet) = (&all[0], &all[1], &all[2]);
    let mut sam = Person::login(org, "Sam", "sam-device").await;
    let mut kim = Person::login(net, "Kim", "kim-device").await;
    let mut ana = Person::login(quiet, "Ana", "ana-device").await;

    let looks_up = async |person: &mut Person, address: String| {
        person.ask(RoomRequest::Directory { name: address }).await;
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
        looks_up(&mut kim, at("Ana", "quiet.heimdall.test")).await,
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

/// Starts the conversation of `key` on Kim's own server, as whoever
/// added the other first does.
async fn start_room(kim: &mut Person, key: &RoomKey) -> u32 {
    let (sub, _, _) = kim.open(key, None).await;
    kim.ask(RoomRequest::Create {
        room: key.id(),
        group_info: b"info 0".to_vec(),
        closable: true,
    })
    .await;
    kim.find(|e| matches!(e, RoomEvent::Accepted { .. }).then_some(()))
        .await;
    sub
}

#[tokio::test]
async fn two_people_on_two_servers_share_a_room() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut sam = Person::login(net, "Sam", "sam-device").await;
    let key = RoomKey::random();
    let room = key.id();
    let kim_sub = start_room(&mut kim, &key).await;

    // Sam opens it through his own server. Each hears of the other.
    let (sam_sub, others, last) = sam.open(&key, Some(ORG)).await;
    assert_eq!((others, last), (vec![kim_sub], 0));
    assert_eq!(
        kim.event().await,
        RoomEvent::Joined {
            room: room.clone(),
            sub: sam_sub
        }
    );

    // The group is the hub's: Sam fetches it and commits to it there.
    sam.ask(RoomRequest::Fetch {
        room: room.clone(),
        from_epoch: None,
    })
    .await;
    let epoch = sam
        .find(|e| match e {
            RoomEvent::State { epoch, .. } => Some(epoch),
            _ => None,
        })
        .await;
    assert_eq!(epoch, Some(0));
    sam.ask(RoomRequest::Commit {
        room: room.clone(),
        epoch: 0,
        commit: b"commit 1".to_vec(),
        group_info: b"info 1".to_vec(),
    })
    .await;
    assert_eq!(
        sam.event().await,
        RoomEvent::Accepted {
            room: room.clone(),
            epoch: 1
        }
    );
    assert_eq!(
        kim.event().await,
        RoomEvent::Committed {
            room: room.clone(),
            epoch: 0,
            commit: b"commit 1".to_vec()
        }
    );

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
    kim.say(&key, b"from kim", b"kim token").await;
    assert_eq!(kim.hears().await, (1, b"from kim".to_vec()));
    assert_eq!(sam.hears().await, (1, b"from kim".to_vec()));
    sam.say(&key, b"from sam", b"sam token").await;
    assert_eq!(kim.hears().await, (2, b"from sam".to_vec()));
    assert_eq!(sam.hears().await, (2, b"from sam".to_vec()));
    let both_messages = vec![(1, b"from kim".to_vec()), (2, b"from sam".to_vec())];
    assert_eq!(sam.history(&key).await, both_messages);
    assert_eq!(kim.history(&key).await, both_messages);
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
    assert_eq!(sam.history(&key).await, vec![(1, b"from kim".to_vec())]);

    // The history setting is shared: the lower of their choices, on
    // both servers.
    let short = heimdall_proto::Retention {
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

    // What the hub does not take from another server is refused there,
    // and history never reaches it.
    sam.ask(RoomRequest::TalkStart {
        room: room.clone(),
        note: b"note".to_vec(),
        admin: None,
        owner: None,
    })
    .await;
    assert!(matches!(sam.event().await, RoomEvent::Error { .. }));

    // When Sam's connection closes, Kim hears he left.
    drop(sam);
    assert_eq!(
        kim.event().await,
        RoomEvent::Left {
            room: room.clone(),
            sub: sam_sub
        }
    );

    // Closing the conversation closes it on both servers.
    let mut sam = Person::login(net, "Sam", "sam-device").await;
    let (_, _, last) = sam.open(&key, Some(ORG)).await;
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

#[tokio::test]
async fn what_a_room_keeps_waits_for_a_server_with_nobody_connected() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let key = RoomKey::random();
    start_room(&mut kim, &key).await;
    // Sam opens the room once, so his server follows it, and goes.
    let mut sam = Person::login(net, "Sam", "sam-device").await;
    sam.open(&key, Some(ORG)).await;
    kim.find(|e| matches!(e, RoomEvent::Joined { .. }).then_some(()))
        .await;
    drop(sam);
    kim.find(|e| matches!(e, RoomEvent::Left { .. }).then_some(()))
        .await;

    // With no link, what Kim sends still reaches Sam's server.
    kim.say(&key, b"one", b"t1").await;
    kim.say(&key, b"two", b"t2").await;
    kim.say(&key, b"three", b"t3").await;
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
    let waiting = || async { org.db.deliveries_waiting(NET).await.unwrap().0 };
    for _ in 0..100 {
        if waiting().await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Delivered, and so no longer held by the hub.
    assert_eq!(waiting().await, 0);

    // Sam comes back and finds them, under his server's numbers.
    let mut sam = Person::login(net, "Sam", "sam-device").await;
    let (_, _, last) = sam.open(&key, Some(ORG)).await;
    assert_eq!(last, 3);
    assert_eq!(
        sam.history(&key).await,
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

#[tokio::test]
async fn a_device_is_told_when_the_hub_goes_and_comes_back() {
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let mut kim = Person::login(org, "Kim", "kim-device").await;
    let mut sam = Person::login(net, "Sam", "sam-device").await;
    let key = RoomKey::random();
    let room = key.id();
    start_room(&mut kim, &key).await;
    sam.open(&key, Some(ORG)).await;
    kim.find(|e| matches!(e, RoomEvent::Joined { .. }).then_some(()))
        .await;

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
    sam.say(&key, b"lost", b"t").await;
    assert!(matches!(sam.event().await, RoomEvent::Error { .. }));
    // What Kim says meanwhile is refused by Sam's server, and held.
    kim.say(&key, b"while away", b"t").await;
    kim.hears().await;

    // It talks to Kim's again: Sam is told, opens the room again with a
    // new proof, and finds what was held.
    net.db.clear_federation_policy(ORG, true).await.unwrap();
    sam.find(|e| matches!(e, RoomEvent::Reachable { .. }).then_some(()))
        .await;
    sam.open(&key, Some(ORG)).await;
    kim.find(|e| matches!(e, RoomEvent::Joined { .. }).then_some(()))
        .await;
    for _ in 0..100 {
        if !sam.history(&key).await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(sam.history(&key).await, vec![(1, b"while away".to_vec())]);
    sam.quiet().await;
}
