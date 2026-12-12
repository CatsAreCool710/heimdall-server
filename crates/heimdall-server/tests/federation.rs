//! Two real servers on local ports, under `.test` names, each with
//! WebSocket clients logged in as the apps are: what people on one
//! server can do with people on the other.

use std::collections::VecDeque;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use heimdall_e2ee::AccountSecret;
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
}

impl Person {
    /// Logs in as `name` on `server` with device `device`.
    async fn login(server: &Server, name: &str, device: &str) -> Person {
        let (ws, _) = connect_async(&server.url).await.unwrap();
        let mut person = Person {
            ws,
            account: VecDeque::new(),
            room: VecDeque::new(),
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
                        event: RoomEvent::Ready { .. },
                    } => continue,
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
