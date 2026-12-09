//! Starts a real server on a free port, with an in-memory database, and
//! drives it with WebSocket clients: logged-in account connections,
//! anonymous room connections, and signed-in ones for channels.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use heimdall_e2ee::{AccountSecret, ChannelAdmin, Link, RoomKey};
use heimdall_proto::passes::PassRequest;
use heimdall_proto::{
    AdminRequest, AudioDown, AudioUp, ClientMessage, PROTOCOL_VERSION, Pass, PassKey, PushEvent,
    RoomCommit, RoomEvent, RoomRequest, ServerMessage, SignupMode,
};
use heimdall_server::db::{Db, NewAccount, TokenKind};
use heimdall_server::{Config, serve};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const PASSWORD: &str = "test password";

struct Server {
    url: String,
    db: Db,
}

/// Starts a server for `example.org` with accounts Kim, Sam and Ana.
async fn start_with(config: Config) -> Server {
    let db = Db::open_in_memory().await.unwrap();
    for name in ["Kim", "Sam", "Ana"] {
        db.create_user(name, PASSWORD).await.unwrap();
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ws", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, config, db.clone()));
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
    ws.send(Message::Text(msg.to_json().into())).await.unwrap();
}

async fn send_room(ws: &mut Ws, msg: RoomRequest) {
    ws.send(Message::Text(msg.to_json().into())).await.unwrap();
}

/// Next message, skipping pings. Fails the test after two seconds.
async fn next(ws: &mut Ws) -> Message {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("timed out waiting for a message")
            .expect("connection closed")
            .unwrap();
        if !matches!(msg, Message::Ping(_) | Message::Pong(_)) {
            return msg;
        }
    }
}

/// The next message on an account connection.
async fn recv(ws: &mut Ws) -> ServerMessage {
    match next(ws).await {
        Message::Text(t) => ServerMessage::from_json(t.as_str()).unwrap(),
        other => panic!("expected a control message, got {other:?}"),
    }
}

/// The next message on an account connection that is not a notice or a
/// device list.
async fn recv_event(ws: &mut Ws) -> ServerMessage {
    loop {
        match recv(ws).await {
            ServerMessage::Notice { .. } | ServerMessage::Devices { .. } => continue,
            other => return other,
        }
    }
}

/// The next message on a room connection.
async fn recv_room(ws: &mut Ws) -> RoomEvent {
    match next(ws).await {
        Message::Text(t) => RoomEvent::from_json(t.as_str()).unwrap(),
        other => panic!("expected a room event, got {other:?}"),
    }
}

async fn recv_audio(ws: &mut Ws) -> AudioDown {
    match next(ws).await {
        Message::Binary(b) => AudioDown::decode(&b).unwrap(),
        other => panic!("expected audio, got {other:?}"),
    }
}

/// Asserts nothing arrives for a short while.
async fn quiet(ws: &mut Ws) {
    loop {
        match tokio::time::timeout(Duration::from_millis(250), ws.next()).await {
            Err(_) => return,
            Ok(Some(Ok(Message::Ping(_)))) => continue,
            Ok(other) => panic!("expected silence, got {other:?}"),
        }
    }
}

fn password_login(name: &str, device: Option<&str>, key_device: Option<&str>) -> ClientMessage {
    ClientMessage::Login {
        username: name.into(),
        password: PASSWORD.into(),
        protocol: PROTOCOL_VERSION,
        device: device.map(Into::into),
        key_device: key_device.map(Into::into),
    }
}

/// Sends the first message on a new connection and returns the reply.
async fn first_reply(url: &str, msg: ClientMessage) -> (Ws, ServerMessage) {
    let (mut ws, _) = connect_async(url).await.unwrap();
    send(&mut ws, msg).await;
    let reply = recv(&mut ws).await;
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

fn pass_keys(welcome: &ServerMessage) -> Vec<PassKey> {
    match welcome {
        ServerMessage::Welcome { pass_keys, .. } => pass_keys.clone(),
        other => panic!("expected welcome, got {other:?}"),
    }
}

/// Asks for `count` passes on an account connection.
async fn passes(account: &mut Ws, keys: &[PassKey], count: usize) -> Vec<Pass> {
    let request = PassRequest::new(count);
    send(
        account,
        ClientMessage::PassRequest {
            blinded: request.blinded.clone(),
        },
    )
    .await;
    match recv_event(account).await {
        ServerMessage::Passes {
            day,
            evaluated,
            proof,
            ..
        } => {
            let key = keys
                .iter()
                .find(|k| k.day == day)
                .expect("a key for the day");
            request.finish(day, &key.key, &evaluated, &proof).unwrap()
        }
        other => panic!("expected passes, got {other:?}"),
    }
}

/// Opens a room connection with a pass. Returns it and its challenge.
async fn room_connect(url: &str, keys: &[PassKey], pass: Pass) -> (Ws, Vec<u8>) {
    let (mut ws, _) = connect_async(url).await.unwrap();
    send_room(
        &mut ws,
        RoomRequest::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await;
    match recv_room(&mut ws).await {
        RoomEvent::Keys { pass_keys } => {
            assert_eq!(pass_keys, keys, "the same keys as the account connection")
        }
        other => panic!("expected keys, got {other:?}"),
    }
    send_room(&mut ws, RoomRequest::Pass { pass }).await;
    match recv_room(&mut ws).await {
        RoomEvent::Ready { challenge } => (ws, challenge),
        other => panic!("expected ready, got {other:?}"),
    }
}

/// Gets a ticket on the account connection and opens a signed-in room
/// connection with it.
async fn ticket_connect(url: &str, account: &mut Ws) -> (Ws, Vec<u8>) {
    send(account, ClientMessage::RoomTicket).await;
    let ticket = wait_for(account, |m| match m {
        ServerMessage::RoomTicket { ticket } => Some(ticket),
        _ => None,
    })
    .await;
    let (mut ws, _) = connect_async(url).await.unwrap();
    send_room(
        &mut ws,
        RoomRequest::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await;
    assert!(matches!(recv_room(&mut ws).await, RoomEvent::Keys { .. }));
    send_room(&mut ws, RoomRequest::Ticket { ticket }).await;
    match recv_room(&mut ws).await {
        RoomEvent::Ready { challenge } => (ws, challenge),
        other => panic!("expected ready, got {other:?}"),
    }
}

/// Logs in as `name` and opens a room connection, as the app does.
async fn connect(url: &str, name: &str) -> Person {
    let (mut account, welcome) =
        login_as(url, name, &format!("{}-device", name.to_lowercase())).await;
    let keys = pass_keys(&welcome);
    let pass = passes(&mut account, &keys, 1).await.remove(0);
    let (room, challenge) = room_connect(url, &keys, pass).await;
    Person {
        account,
        room,
        challenge,
    }
}

struct Person {
    account: Ws,
    room: Ws,
    challenge: Vec<u8>,
}

impl Person {
    /// Swaps the anonymous room connection for a signed-in one, which
    /// channels need.
    async fn sign_in(&mut self, url: &str) {
        let (room, challenge) = ticket_connect(url, &mut self.account).await;
        self.room = room;
        self.challenge = challenge;
    }

    fn open_request(&self, key: &RoomKey, watch: Option<&str>) -> RoomRequest {
        RoomRequest::Open {
            room: key.id(),
            auth_key: key.auth_key(),
            proof: key.prove(&self.challenge),
            watch: watch.map(Into::into),
        }
    }

    /// Opens a room and returns this connection's number in it.
    async fn open(&mut self, key: &RoomKey) -> u32 {
        let open = self.open_request(key, None);
        send_room(&mut self.room, open).await;
        match recv_room(&mut self.room).await {
            RoomEvent::Opened { room, sub, .. } if room == key.id() => sub,
            other => panic!("expected opened, got {other:?}"),
        }
    }

    async fn talk_start(&mut self, key: &RoomKey, note: &[u8]) -> u32 {
        send_room(
            &mut self.room,
            RoomRequest::TalkStart {
                room: key.id(),
                note: note.to_vec(),
                admin: None,
            },
        )
        .await;
        match recv_room(&mut self.room).await {
            RoomEvent::TalkGranted { stream, .. } => stream,
            other => panic!("expected a grant, got {other:?}"),
        }
    }
}

async fn send_frames(ws: &mut Ws, frames: u32, fill: u8) {
    for seq in 0..frames {
        ws.send(Message::Binary(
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

#[tokio::test]
async fn login_rules() {
    let server = start().await;
    let attempt = |user: &'static str, password: &'static str, protocol: u32| {
        let url = server.url.clone();
        async move {
            let msg = ClientMessage::Login {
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
        "wrong username or password"
    ));
    assert!(is_error(
        attempt("Nobody", PASSWORD, PROTOCOL_VERSION).await,
        "wrong username or password"
    ));
    assert!(is_error(attempt("Kim", PASSWORD, 1).await, "protocol"));
    assert!(is_error(
        attempt("Kim@other.net", PASSWORD, PROTOCOL_VERSION).await,
        "another server"
    ));

    // A full address on our own domain works, and so does any case.
    login(&server.url, "kim@EXAMPLE.org").await;
    login(&server.url, "sAM").await;

    server.db.set_disabled("Ana", true).await.unwrap();
    assert!(is_error(
        attempt("Ana", PASSWORD, PROTOCOL_VERSION).await,
        "disabled"
    ));

    // A room request without saying hello first gets nowhere.
    let (mut ws, _) = connect_async(&server.url).await.unwrap();
    send_room(&mut ws, RoomRequest::Directory { name: "Kim".into() }).await;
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
        admin: false,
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
    send(&mut again, ClientMessage::ForgetDevice).await;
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
        ClientMessage::Admin(AdminRequest::SetSignups {
            mode: SignupMode::Open,
        }),
    )
    .await;
    assert!(
        matches!(recv_event(&mut sam).await, ServerMessage::Error { message } if message.contains("only admins"))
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
        matches!(recv_event(&mut kim).await, ServerMessage::Error { message } if message.contains("only admins"))
    );
}

#[tokio::test]
async fn admins_approve_sign_ups_and_disable_accounts() {
    let server = start().await;
    server.db.set_admin("Kim", true).await.unwrap();
    let mut kim = login(&server.url, "Kim").await;
    admin_state(&mut kim).await;

    send(
        &mut kim,
        ClientMessage::Admin(AdminRequest::SetSignups {
            mode: SignupMode::Approval,
        }),
    )
    .await;
    let ServerMessage::AdminState { signups, .. } = admin_state(&mut kim).await else {
        unreachable!()
    };
    assert_eq!(signups, SignupMode::Approval);

    server
        .db
        .create_account(
            "Bo",
            PASSWORD,
            NewAccount::Pending {
                note: "hello".into(),
            },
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
        &mut sam.account,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
        },
    )
    .await;
    wait_for(&mut sam.account, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;
    send_room(&mut sam.room, RoomRequest::Directory { name: "Sam".into() }).await;
    assert!(matches!(
        recv_room(&mut sam.room).await,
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
        matches!(recv_event(&mut sam.account).await, ServerMessage::Error { message } if message.contains("disabled"))
    );
    send_room(&mut sam.room, RoomRequest::Directory { name: "Sam".into() }).await;
    assert!(matches!(
        recv_room(&mut sam.room).await,
        RoomEvent::DirectoryEntry { identity: None, .. }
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
        },
    )
    .await;
    assert!(
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("check out"))
    );

    send(
        &mut pc,
        ClientMessage::SetIdentity {
            identity: secret.identity_info(),
            replace: false,
        },
    )
    .await;
    wait_for(&mut pc, |m| {
        matches!(m, ServerMessage::Devices { .. }).then_some(())
    })
    .await;
    send(&mut pc, ClientMessage::SetDevice { cert: cert.clone() }).await;
    let devices = wait_for(&mut pc, |m| match m {
        ServerMessage::Devices { devices } => Some(devices),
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
        ServerMessage::Devices { devices } => Some(devices),
        _ => None,
    })
    .await;
    assert_eq!(devices.len(), 2, "the PC hears about the phone");

    // Anyone admitted can look the account up, without saying who asks.
    let keys = pass_keys(&welcome);
    let pass = passes(&mut phone, &keys, 1).await.remove(0);
    let (mut room, _) = room_connect(&server.url, &keys, pass).await;
    send_room(
        &mut room,
        RoomRequest::Directory {
            name: "kim@example.org".into(),
        },
    )
    .await;
    let RoomEvent::DirectoryEntry {
        name,
        identity,
        devices,
    } = recv_room(&mut room).await
    else {
        panic!()
    };
    assert_eq!(name, "Kim");
    assert_eq!(identity, Some(secret.identity_info()));
    assert_eq!(devices.len(), 2);
    send_room(
        &mut room,
        RoomRequest::Directory {
            name: "Nobody".into(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut room).await,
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
        },
    )
    .await;
    loop {
        match next(&mut pc).await {
            Message::Text(t) if t.contains("keys were changed") => {}
            Message::Close(_) => break,
            _ => continue,
        }
    }
    let devices = wait_for(&mut phone, |m| match m {
        ServerMessage::Devices { devices } => Some(devices),
        _ => None,
    })
    .await;
    assert!(devices.is_empty());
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
        matches!(recv(&mut pc).await, ServerMessage::Error { message } if message.contains("no new device"))
    );

    // The phone shows a code and waits; the PC hears so.
    let code = heimdall_e2ee::link_code();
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
async fn notes_wait_in_the_inbox_and_reach_every_device() {
    let server = start().await;
    let mut sam = connect(&server.url, "Sam").await;

    // Kim is offline: the note waits.
    send_room(
        &mut sam.room,
        RoomRequest::Deliver {
            to: "Kim".into(),
            data: b"sealed invite".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Delivered { to: "Kim".into() }
    );
    let (mut pc, _) = login_as(&server.url, "Kim", "kim-pc-0001").await;
    let item = wait_for(&mut pc, |m| match m {
        ServerMessage::Inbox { mut items } => Some(items.remove(0)),
        _ => None,
    })
    .await;
    assert_eq!(item.data, b"sealed invite");

    // Online, every device gets the next one at once.
    let (mut phone, _) = login_as(&server.url, "Kim", "kim-phone-01").await;
    wait_for(&mut phone, |m| {
        matches!(m, ServerMessage::Inbox { .. }).then_some(())
    })
    .await;
    send_room(
        &mut sam.room,
        RoomRequest::Deliver {
            to: "kim@example.org".into(),
            data: b"second".to_vec(),
        },
    )
    .await;
    recv_room(&mut sam.room).await;
    for ws in [&mut pc, &mut phone] {
        let items = wait_for(ws, |m| match m {
            ServerMessage::Inbox { items } => Some(items),
            _ => None,
        })
        .await;
        assert_eq!(items[0].data, b"second");
    }

    // Read notes are deleted.
    send(&mut pc, ClientMessage::InboxAck { id: item.id }).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let kim = server.db.find_user("Kim").await.unwrap().unwrap();
    assert_eq!(server.db.inbox(kim.id).await.unwrap().len(), 1);

    // Nobody to deliver to, or too large.
    send_room(
        &mut sam.room,
        RoomRequest::Deliver {
            to: "Nobody".into(),
            data: b"x".to_vec(),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.room).await,
        RoomEvent::Error { .. }
    ));
    let huge = vec![0; heimdall_proto::MAX_NOTE + 1];
    send_room(
        &mut sam.room,
        RoomRequest::Deliver {
            to: "Kim".into(),
            data: huge,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut sam.room).await, RoomEvent::Error { message } if message.contains("too large"))
    );
}

// --- passes and room connections ----------------------------------------------

#[tokio::test]
async fn passes_admit_a_room_connection_once() {
    let server = start().await;
    let (mut kim, welcome) = login_as(&server.url, "Kim", "kim-pc-0001").await;
    let keys = pass_keys(&welcome);
    assert_eq!(keys.len(), 2, "today's and yesterday's");
    let mut got = passes(&mut kim, &keys, 3).await;
    assert_eq!(got.len(), 3);

    let pass = got.remove(0);
    room_connect(&server.url, &keys, pass.clone()).await;

    let refused = |pass: Pass| {
        let url = server.url.clone();
        async move {
            let (mut ws, _) = connect_async(&url).await.unwrap();
            send_room(
                &mut ws,
                RoomRequest::Hello {
                    protocol: PROTOCOL_VERSION,
                },
            )
            .await;
            assert!(matches!(recv_room(&mut ws).await, RoomEvent::Keys { .. }));
            send_room(&mut ws, RoomRequest::Pass { pass }).await;
            match tokio::time::timeout(Duration::from_secs(3), ws.next())
                .await
                .unwrap()
            {
                Some(Ok(Message::Text(t))) => match RoomEvent::from_json(t.as_str()).unwrap() {
                    RoomEvent::Error { message } => message,
                    other => panic!("expected an error, got {other:?}"),
                },
                other => panic!("expected an error, got {other:?}"),
            }
        }
    };
    assert!(refused(pass).await.contains("used already"));
    let mut forged = got.remove(0);
    forged.output[0] ^= 1;
    assert!(refused(forged).await.contains("not valid"));

    // A room connection must show a pass before anything else.
    let (mut ws, _) = connect_async(&server.url).await.unwrap();
    send_room(
        &mut ws,
        RoomRequest::Hello {
            protocol: PROTOCOL_VERSION,
        },
    )
    .await;
    recv_room(&mut ws).await;
    send_room(&mut ws, RoomRequest::Directory { name: "Kim".into() }).await;
    assert!(
        matches!(recv_room(&mut ws).await, RoomEvent::Error { message } if message.contains("pass first"))
    );

    // Too many at once are refused.
    let request = PassRequest::new(64);
    let mut blinded = request.blinded.clone();
    blinded.push(blinded[0].clone());
    send(&mut kim, ClientMessage::PassRequest { blinded }).await;
    assert!(matches!(recv(&mut kim).await, ServerMessage::Error { .. }));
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
    send_room(&mut kim.room, stolen).await;
    assert!(
        matches!(recv_room(&mut kim.room).await, RoomEvent::Error { message } if message.contains("proof"))
    );
    let other = RoomKey::random();
    let squat = RoomRequest::Open {
        room: key.id(),
        auth_key: other.auth_key(),
        proof: other.prove(&kim.challenge),
        watch: None,
    };
    send_room(&mut kim.room, squat).await;
    assert!(matches!(
        recv_room(&mut kim.room).await,
        RoomEvent::Error { .. }
    ));
    send_room(
        &mut kim.room,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: None,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut kim.room).await, RoomEvent::Rejected { .. }),
        "not open"
    );

    // With the key: in, and the room's others are told only a number.
    let kim_sub = kim.open(&key).await;
    let open = sam.open_request(&key, None);
    send_room(&mut sam.room, open).await;
    let RoomEvent::Opened {
        sub: sam_sub,
        exists: false,
        others,
        ..
    } = recv_room(&mut sam.room).await
    else {
        panic!()
    };
    assert_eq!(others, [kim_sub]);
    assert_eq!(
        recv_room(&mut kim.room).await,
        RoomEvent::Joined {
            room: key.id(),
            sub: sam_sub
        }
    );

    // Leaving tells the others.
    send_room(&mut sam.room, RoomRequest::Leave { room: key.id() }).await;
    assert_eq!(
        recv_room(&mut kim.room).await,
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
    recv_room(&mut kim.room).await; // Sam joined

    send_room(
        &mut kim.room,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.room).await,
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
    send_room(&mut kim.room, create(b"info 0")).await;
    assert_eq!(
        recv_room(&mut kim.room).await,
        RoomEvent::Accepted {
            room: key.id(),
            epoch: 0
        }
    );
    send_room(&mut sam.room, create(b"mine")).await;
    assert!(
        matches!(recv_room(&mut sam.room).await, RoomEvent::Rejected { .. }),
        "started once"
    );

    // The first commit for an epoch wins; the other side hears it.
    let commit = |epoch: u64, data: &[u8]| RoomRequest::Commit {
        room: key.id(),
        epoch,
        commit: data.to_vec(),
        group_info: [b"info after ".as_slice(), data].concat(),
    };
    send_room(&mut sam.room, commit(0, b"sam joins")).await;
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Accepted {
            room: key.id(),
            epoch: 1
        }
    );
    assert_eq!(
        recv_room(&mut kim.room).await,
        RoomEvent::Committed {
            room: key.id(),
            epoch: 0,
            commit: b"sam joins".to_vec()
        }
    );
    send_room(&mut kim.room, commit(0, b"late")).await;
    assert!(matches!(
        recv_room(&mut kim.room).await,
        RoomEvent::Rejected { .. }
    ));

    // A device that was away catches up from its epoch, or joins afresh.
    send_room(
        &mut kim.room,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: Some(0),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.room).await,
        RoomEvent::State {
            room: key.id(),
            epoch: Some(1),
            commits: vec![RoomCommit {
                epoch: 0,
                commit: b"sam joins".to_vec()
            }],
            group_info: None
        }
    );
    send_room(
        &mut kim.room,
        RoomRequest::Fetch {
            room: key.id(),
            from_epoch: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.room).await,
        RoomEvent::State {
            room: key.id(),
            epoch: Some(1),
            commits: vec![],
            group_info: Some(b"info after sam joins".to_vec())
        }
    );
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
    recv_room(&mut kim.room).await;
    ana.open(&key).await;
    recv_room(&mut kim.room).await;
    recv_room(&mut sam.room).await;

    send_room(
        &mut kim.room,
        RoomRequest::Post {
            room: key.id(),
            to: None,
            data: b"here".to_vec(),
        },
    )
    .await;
    for ws in [&mut sam.room, &mut ana.room] {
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
        &mut kim.room,
        RoomRequest::Post {
            room: key.id(),
            to: Some(sam_sub),
            data: b"just you".to_vec(),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Posted {
            room: key.id(),
            from: kim_sub,
            data: b"just you".to_vec()
        }
    );
    quiet(&mut ana.room).await;
    quiet(&mut kim.room).await;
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
    recv_room(&mut kim.room).await;
    // Ana is in another room.
    ana.open(&RoomKey::random()).await;

    let stream = kim.talk_start(&key, b"sealed: kim").await;
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::TalkStarted {
            room: key.id(),
            stream,
            from: kim_sub,
            note: b"sealed: kim".to_vec()
        }
    );
    send_frames(&mut kim.room, 3, 5).await;
    for seq in 0..3 {
        assert_eq!(
            recv_audio(&mut sam.room).await,
            AudioDown {
                stream,
                seq,
                payload: vec![5; 20]
            }
        );
    }
    quiet(&mut ana.room).await;

    // The floor is taken: Sam hears whose turn it is, sealed.
    send_room(
        &mut sam.room,
        RoomRequest::TalkStart {
            room: key.id(),
            note: b"sealed: sam".to_vec(),
            admin: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Busy {
            room: key.id(),
            note: b"sealed: kim".to_vec()
        }
    );

    send_room(&mut kim.room, RoomRequest::TalkEnd).await;
    assert_eq!(
        recv_room(&mut sam.room).await,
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
        &mut ana.room,
        RoomRequest::TalkStart {
            room: elsewhere.id(),
            note: vec![],
            admin: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.room).await,
        RoomEvent::Error { .. }
    ));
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
    recv_room(&mut kim.room).await;

    let stream = kim.talk_start(&key, b"").await;
    recv_room(&mut sam.room).await; // talk started
    let ended = RoomEvent::TalkEnded {
        room: key.id(),
        stream,
        reason: Some("time limit reached".into()),
    };
    // Both the talker and the listener are told.
    assert_eq!(recv_room(&mut kim.room).await, ended);
    assert_eq!(recv_room(&mut sam.room).await, ended);
}

#[tokio::test]
async fn talker_disconnect_frees_the_floor() {
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    let key = RoomKey::random();
    let kim_sub = kim.open(&key).await;
    sam.open(&key).await;
    recv_room(&mut kim.room).await;

    let stream = kim.talk_start(&key, b"").await;
    recv_room(&mut sam.room).await; // talk started
    drop(kim);
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::TalkEnded {
            room: key.id(),
            stream,
            reason: None
        }
    );
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Left {
            room: key.id(),
            sub: kim_sub
        }
    );
    sam.talk_start(&key, b"").await;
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
    recv_room(&mut kim.room).await;
    send_room(
        &mut kim.room,
        RoomRequest::Create {
            room: direct.id(),
            group_info: vec![1],
            closable: true,
        },
    )
    .await;
    recv_room(&mut kim.room).await;
    send_room(&mut sam.room, RoomRequest::Close { room: direct.id() }).await;
    assert_eq!(
        recv_room(&mut kim.room).await,
        RoomEvent::Closed { room: direct.id() }
    );
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Closed { room: direct.id() }
    );
    assert_eq!(server.db.room(&direct.id()).await.unwrap(), None);

    // Channels: a name in the directory and a room nobody can close.
    kim.sign_in(&server.url).await;
    sam.sign_in(&server.url).await;
    send_room(
        &mut kim.room,
        RoomRequest::ChannelCreate {
            name: "Hiking".into(),
            admin_key: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut kim.room).await,
        RoomEvent::Channel {
            query: "Hiking".into(),
            name: Some("Hiking".into()),
            created: true
        }
    );
    send_room(
        &mut sam.room,
        RoomRequest::ChannelCreate {
            name: "hiking".into(),
            admin_key: None,
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Channel {
            query: "hiking".into(),
            name: None,
            created: false
        }
    );
    send_room(
        &mut sam.room,
        RoomRequest::ChannelFind {
            name: "HIKING".into(),
        },
    )
    .await;
    assert_eq!(
        recv_room(&mut sam.room).await,
        RoomEvent::Channel {
            query: "HIKING".into(),
            name: Some("Hiking".into()),
            created: false
        }
    );
    let channel = RoomKey::for_channel("Hiking", "example.org");
    kim.open(&channel).await;
    // Made closable, a channel's room could be wiped by whoever made it.
    send_room(
        &mut kim.room,
        RoomRequest::Create {
            room: channel.id(),
            group_info: vec![1],
            closable: true,
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut kim.room).await, RoomEvent::Rejected { reason, .. } if reason.contains("cannot be closable"))
    );
    kim.open(&channel).await;
    send_room(
        &mut kim.room,
        RoomRequest::Create {
            room: channel.id(),
            group_info: vec![1],
            closable: false,
        },
    )
    .await;
    recv_room(&mut kim.room).await;
    send_room(&mut kim.room, RoomRequest::Close { room: channel.id() }).await;
    assert!(
        matches!(recv_room(&mut kim.room).await, RoomEvent::Error { message } if message.contains("cannot be closed"))
    );
    assert!(server.db.room(&channel.id()).await.unwrap().is_some());

    // An admin starts it over: the next member makes a new group.
    assert!(server.db.reset_room(&channel.id()).await.unwrap());
    send_room(
        &mut kim.room,
        RoomRequest::Fetch {
            room: channel.id(),
            from_epoch: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.room).await,
        RoomEvent::State { epoch: None, .. }
    ));
}

#[tokio::test]
async fn only_the_channel_admin_key_moderates() {
    use heimdall_proto::moderation::Policy;
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut sam = connect(&server.url, "Sam").await;
    kim.sign_in(&server.url).await;
    sam.sign_in(&server.url).await;
    let admin = ChannelAdmin::generate();
    send_room(
        &mut kim.room,
        RoomRequest::ChannelCreate {
            name: "Hiking".into(),
            admin_key: Some(admin.public()),
        },
    )
    .await;
    recv_room(&mut kim.room).await;
    let channel = RoomKey::for_channel("Hiking", "example.org");
    let room = channel.id();
    kim.open(&channel).await;
    let sam_sub = sam.open(&channel).await;
    recv_room(&mut kim.room).await; // Sam joined

    // Not the admin key: nothing happens.
    let eve = ChannelAdmin::generate();
    send_room(
        &mut sam.room,
        RoomRequest::Kick {
            room: room.clone(),
            sub: sam_sub,
            signature: eve.sign_action(&sam.challenge, &room, &format!("kick {sam_sub}")),
        },
    )
    .await;
    assert!(
        matches!(recv_room(&mut sam.room).await, RoomEvent::Error { message } if message.contains("only a channel admin"))
    );
    let rules = |version| Policy {
        room: room.clone(),
        version,
        talk_limit: 10,
        ..Policy::default()
    };
    send_room(
        &mut sam.room,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: eve.sign_policy(&rules(1)),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.room).await,
        RoomEvent::Error { .. }
    ));
    // Signed for Kim's connection, it does not work on Sam's.
    send_room(
        &mut sam.room,
        RoomRequest::Kick {
            room: room.clone(),
            sub: sam_sub,
            signature: admin.sign_action(&kim.challenge, &room, &format!("kick {sam_sub}")),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.room).await,
        RoomEvent::Error { .. }
    ));

    // The admin's rules go to everyone; older ones are refused.
    send_room(
        &mut kim.room,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(2)),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.room).await,
        RoomEvent::ChannelChanged { talk_limit: 10, .. }
    ));
    recv_room(&mut kim.room).await;
    send_room(
        &mut kim.room,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(1)),
        },
    )
    .await;
    // An older version gets the channel's current state back, to make the
    // change again on top of.
    match recv_room(&mut kim.room).await {
        RoomEvent::RulesOutdated {
            room: r,
            state,
            talk_limit,
        } => {
            assert_eq!(r, room);
            assert_eq!(talk_limit, 10);
            let current = state
                .policy
                .and_then(|p| p.open(&admin.public()))
                .expect("the current rules, signed");
            assert_eq!(current.version, 2);
        }
        other => panic!("expected RulesOutdated, got {other:?}"),
    }

    // The admin puts Sam out.
    send_room(
        &mut kim.room,
        RoomRequest::Kick {
            room: room.clone(),
            sub: sam_sub,
            signature: admin.sign_action(&kim.challenge, &room, &format!("kick {sam_sub}")),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut sam.room).await,
        RoomEvent::Kicked { .. }
    ));
}

#[tokio::test]
async fn channels_keep_banned_accounts_out() {
    use heimdall_proto::moderation::{Domains, Policy};
    let server = start().await;
    let mut kim = connect(&server.url, "Kim").await;
    let mut ana = connect(&server.url, "Ana").await;
    let admin = ChannelAdmin::generate();
    send_room(
        &mut kim.room,
        RoomRequest::ChannelCreate {
            name: "Hiking".into(),
            admin_key: Some(admin.public()),
        },
    )
    .await;
    recv_room(&mut kim.room).await;
    let channel = RoomKey::for_channel("Hiking", "example.org");
    let room = channel.id();

    // Anonymous, a channel does not open, so nobody gets in unseen.
    let open = ana.open_request(&channel, None);
    send_room(&mut ana.room, open).await;
    assert!(
        matches!(recv_room(&mut ana.room).await, RoomEvent::Error { message } if message.contains("signed-in"))
    );

    // A ticket opens one connection, once.
    send(&mut ana.account, ClientMessage::RoomTicket).await;
    let ticket = wait_for(&mut ana.account, |m| match m {
        ServerMessage::RoomTicket { ticket } => Some(ticket),
        _ => None,
    })
    .await;
    for attempt in 0..2 {
        let (mut ws, _) = connect_async(&server.url).await.unwrap();
        send_room(
            &mut ws,
            RoomRequest::Hello {
                protocol: PROTOCOL_VERSION,
            },
        )
        .await;
        recv_room(&mut ws).await;
        send_room(
            &mut ws,
            RoomRequest::Ticket {
                ticket: ticket.clone(),
            },
        )
        .await;
        let event = recv_room(&mut ws).await;
        if attempt == 0 {
            assert!(matches!(event, RoomEvent::Ready { .. }), "{event:?}");
        } else {
            assert!(
                matches!(&event, RoomEvent::Error { message } if message.contains("ticket")),
                "{event:?}"
            );
        }
    }

    kim.sign_in(&server.url).await;
    ana.sign_in(&server.url).await;
    kim.open(&channel).await;
    ana.open(&channel).await;
    recv_room(&mut kim.room).await; // Ana joined

    // Banned, Ana is put out at once and cannot come back.
    let rules = |version, banned: &[&str], domains| Policy {
        room: room.clone(),
        version,
        banned: banned.iter().map(|b| b.to_string()).collect(),
        domains,
        ..Policy::default()
    };
    send_room(
        &mut kim.room,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: admin.sign_policy(&rules(1, &["ANA@example.org"], Domains::Open)),
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.room).await,
        RoomEvent::ChannelChanged { .. }
    ));
    assert_eq!(
        recv_room(&mut ana.room).await,
        RoomEvent::Banned { room: room.clone() }
    );
    assert!(matches!(
        recv_room(&mut kim.room).await,
        RoomEvent::ChannelChanged { .. }
    ));
    assert!(matches!(
        recv_room(&mut kim.room).await,
        RoomEvent::Left { .. }
    ));
    let open = ana.open_request(&channel, None);
    send_room(&mut ana.room, open).await;
    assert_eq!(
        recv_room(&mut ana.room).await,
        RoomEvent::Banned { room: room.clone() }
    );
    // Nor can she talk or commit there.
    send_room(
        &mut ana.room,
        RoomRequest::TalkStart {
            room: room.clone(),
            note: vec![1],
            admin: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut ana.room).await,
        RoomEvent::Error { .. }
    ));

    // The ban holds after the admin key is handed on.
    let next = ChannelAdmin::generate();
    send_room(
        &mut kim.room,
        RoomRequest::SetAdminKey {
            room: room.clone(),
            key: next.public(),
            signature: admin.hand_over(&room, &next),
        },
    )
    .await;
    recv_room(&mut kim.room).await;
    let open = ana.open_request(&channel, None);
    send_room(&mut ana.room, open).await;
    assert_eq!(
        recv_room(&mut ana.room).await,
        RoomEvent::Banned { room: room.clone() }
    );

    // Unbanned, Ana is back in; servers left out are kept out too.
    send_room(
        &mut kim.room,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: next.sign_policy(&rules(2, &[], Domains::Open)),
        },
    )
    .await;
    recv_room(&mut kim.room).await;
    ana.open(&channel).await;
    recv_room(&mut kim.room).await; // Ana joined
    send_room(
        &mut kim.room,
        RoomRequest::SetPolicy {
            room: room.clone(),
            policy: next.sign_policy(&rules(3, &[], Domains::Block(vec!["example.org".into()]))),
        },
    )
    .await;
    // That rules out Kim's own server too: both are put out.
    for person in [&mut kim, &mut ana] {
        loop {
            match recv_room(&mut person.room).await {
                RoomEvent::ChannelChanged { .. } | RoomEvent::Left { .. } => {}
                event => {
                    assert_eq!(event, RoomEvent::Banned { room: room.clone() });
                    break;
                }
            }
        }
    }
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
    // room anonymously; then it goes to sleep.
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
    send(&mut phone, subscribe).await;
    loop {
        match recv(&mut phone).await {
            ServerMessage::Notice { message } if message.contains("on for this device") => break,
            ServerMessage::Error { message } => panic!("{message}"),
            _ => continue,
        }
    }
    let keys = pass_keys(&welcome);
    let pass = passes(&mut phone, &keys, 1).await.remove(0);
    let (mut phone_room, challenge) = room_connect(&server.url, &keys, pass).await;
    let room = RoomKey::random();
    let open = RoomRequest::Open {
        room: room.id(),
        auth_key: room.auth_key(),
        proof: room.prove(&challenge),
        watch: Some("watch-1".into()),
    };
    send_room(&mut phone_room, open).await;
    recv_room(&mut phone_room).await;
    let watch = RoomRequest::Watch {
        room: room.id(),
        watch: "watch-1".into(),
        endpoint: endpoint.clone(),
        p256dh: p256dh.clone(),
        auth: auth_b64.clone(),
    };
    send_room(&mut phone_room, watch).await;

    // Without a device token there is nothing to attach inbox push to.
    let mut sam = connect(&server.url, "Sam").await;
    send(
        &mut sam.account,
        ClientMessage::PushSubscribe {
            endpoint,
            p256dh: "x".into(),
            auth: "y".into(),
        },
    )
    .await;
    assert!(
        matches!(recv_event(&mut sam.account).await, ServerMessage::Error { message } if message.contains("stay logged in"))
    );

    // While the phone listens, talk in its room wakes nobody.
    sam.open(&room).await;
    recv_room(&mut phone_room).await; // Sam joined
    sam.talk_start(&room, b"").await;
    send_room(&mut sam.room, RoomRequest::TalkEnd).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pushed.recv())
            .await
            .is_err()
    );

    drop(phone);
    drop(phone_room);
    assert!(matches!(
        recv_room(&mut sam.room).await,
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
    send_room(&mut sam.room, RoomRequest::TalkEnd).await;
    sam.talk_start(&room, b"").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), pushed.recv())
            .await
            .is_err()
    );

    // A note in the inbox wakes the account's subscribed device.
    send_room(
        &mut sam.room,
        RoomRequest::Deliver {
            to: "Kim".into(),
            data: b"sealed".to_vec(),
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
    send_frames(&mut kim, 5, 7).await;
    send(&mut kim, ClientMessage::EchoEnd).await;
    let started = std::time::Instant::now();

    let ServerMessage::EchoStarted { stream } = recv_event(&mut kim).await else {
        panic!("no playback")
    };
    assert_ne!(stream, talked, "playback gets its own stream id");
    for seq in 0..5 {
        assert_eq!(
            recv_audio(&mut kim).await,
            AudioDown {
                stream,
                seq,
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
    // Played at real-time pace after a short pause, not dumped all at once.
    assert!(started.elapsed() >= Duration::from_millis(400 + 4 * 20));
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
        match next(&mut kim).await {
            Message::Binary(_) => continue,
            Message::Text(t) => match ServerMessage::from_json(t.as_str()).unwrap() {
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
            },
            other => panic!("unexpected {other:?}"),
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
    let response = http_get(&server, "/.well-known/heimdall", "ptt.example.org").await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let doc: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(doc["domain"], "example.org");
    assert_eq!(doc["websocket"], "wss://ptt.example.org/ws");
    assert_eq!(doc["protocol"], PROTOCOL_VERSION);
    assert_eq!(doc["signups"], "closed");

    assert!(http_get(&server, "/", "x").await.contains("Heimdall"));
}

#[tokio::test]
async fn discovery_points_at_another_host() {
    // Users are kim@example.net; the server lives on heimdall.example.net.
    let server = start_with(Config {
        domain: "example.net".into(),
        websocket_url: Some("wss://heimdall.example.net/ws".into()),
        ..Config::default()
    })
    .await;
    // Asked through the main domain, as clients do.
    let response = http_get(&server, "/.well-known/heimdall", "example.net").await;
    let body = response.split("\r\n\r\n").nth(1).unwrap();
    let doc: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(doc["domain"], "example.net");
    assert_eq!(doc["websocket"], "wss://heimdall.example.net/ws");
}
