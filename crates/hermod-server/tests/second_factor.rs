//! Second factors from the apps: an authenticator app turned on over the
//! WebSocket, then asked for at password login, with backup codes as the
//! way in when the app is lost.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hermod_proto::{
    ClientMessage, PROTOCOL_VERSION, SecurityEvent, SecurityRequest, ServerMessage,
};
use hermod_server::db::Db;
use hermod_server::{Config, serve_with};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

const PASSWORD: &str = "correct horse battery";
const WAIT: Duration = Duration::from_secs(10);

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start() -> (String, Db) {
    let db = Db::open_in_memory().await.unwrap();
    db.create_user("Kim", PASSWORD).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ws", listener.local_addr().unwrap());
    let config = Config {
        domain: "example.org".into(),
        ..Config::default()
    };
    tokio::spawn(serve_with(listener, config, db.clone(), None));
    (url, db)
}

async fn send(ws: &mut Ws, msg: ClientMessage) {
    ws.send(Message::Text(msg.to_json().into())).await.unwrap();
}

/// The next message that is about logging in or the account (not the
/// notices and lists a server sends after a welcome, and what it says of
/// the account's other connections).
async fn recv(ws: &mut Ws) -> ServerMessage {
    loop {
        let msg = tokio::time::timeout(WAIT, ws.next())
            .await
            .expect("a reply in time")
            .expect("the connection ended")
            .unwrap();
        if let Message::Text(text) = msg {
            let msg = ServerMessage::from_json(text.as_str()).unwrap();
            match msg {
                ServerMessage::Notice { .. }
                | ServerMessage::Devices { .. }
                | ServerMessage::AccountConnections { .. }
                | ServerMessage::Room { .. } => continue,
                _ => return msg,
            }
        }
    }
}

/// Logs in with the password, as the apps do: the reply after the OPAQUE
/// steps (a welcome, a request for a code, or an error), and the
/// connection to go on with.
async fn password_login(url: &str, password: &str) -> (Ws, ServerMessage) {
    let (mut ws, _) = connect_async(url).await.unwrap();
    let (login, request) = hermod_opaque::login_start(password).unwrap();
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
        panic!("no login challenge")
    };
    let finalization = login.finish(password, &response).unwrap();
    send(&mut ws, ClientMessage::LoginFinish { finalization }).await;
    let reply = recv(&mut ws).await;
    (ws, reply)
}

async fn security(ws: &mut Ws, request: SecurityRequest) -> Result<SecurityEvent, String> {
    send(ws, ClientMessage::Security { request }).await;
    match recv(ws).await {
        ServerMessage::Security { event } => Ok(event),
        ServerMessage::Error { message } => Err(message),
        other => panic!("{other:?}"),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The authenticator app the person sets up with the secret shown.
fn authenticator(secret: &str) -> totp_rs::Totp {
    let secret = totp_rs::Secret::try_from_base32(secret.replace(' ', "")).unwrap();
    totp_rs::Builder::new().with_secret(secret).build().unwrap()
}

/// What the app shows at time `t`.
fn code(app: &totp_rs::Totp, t: u64) -> String {
    app.generate(t).to_string()
}

#[tokio::test]
async fn authenticator_app_and_backup_codes_from_the_apps() {
    let (url, _db) = start().await;
    let (mut ws, reply) = password_login(&url, PASSWORD).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");

    // Nothing is on yet; backup codes need a second factor first.
    let Ok(SecurityEvent::Status { status }) = security(&mut ws, SecurityRequest::Status).await
    else {
        panic!()
    };
    assert!(!status.second_factor());
    assert!(
        security(
            &mut ws,
            SecurityRequest::NewBackupCodes {
                code: "123456".into()
            }
        )
        .await
        .unwrap_err()
        .contains("add a passkey first")
    );

    // Set up: the secret comes as text, to type into the app.
    let Ok(SecurityEvent::TotpSetup { secret, uri }) =
        security(&mut ws, SecurityRequest::TotpStart).await
    else {
        panic!()
    };
    assert!(uri.starts_with("otpauth://totp/"), "{uri}");
    let app = authenticator(&secret);
    let t = now();
    // A wrong code does not turn it on.
    let far = code(&app, t + 600);
    assert!(
        security(&mut ws, SecurityRequest::TotpConfirm { code: far })
            .await
            .unwrap_err()
            .contains("Wrong code")
    );
    send(
        &mut ws,
        ClientMessage::Security {
            request: SecurityRequest::TotpConfirm {
                code: code(&app, t),
            },
        },
    )
    .await;
    let SecurityEvent::BackupCodes { codes } = (match recv(&mut ws).await {
        ServerMessage::Security { event } => event,
        other => panic!("{other:?}"),
    }) else {
        panic!("no backup codes")
    };
    assert_eq!(codes.len(), hermod_server::db::BACKUP_CODES);
    let ServerMessage::Security {
        event: SecurityEvent::Status { status },
    } = recv(&mut ws).await
    else {
        panic!()
    };
    assert!(status.totp && status.backup_codes_left as usize == codes.len());

    // Now the password alone is not enough.
    let (mut second, reply) = password_login(&url, PASSWORD).await;
    assert_eq!(
        reply,
        ServerMessage::SecondFactorNeeded {
            totp: true,
            problem: None
        }
    );
    // A wrong code: asked again, with why.
    send(
        &mut second,
        ClientMessage::LoginCode {
            code: code(&app, t + 600),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut second).await,
        ServerMessage::SecondFactorNeeded {
            totp: true,
            problem: Some(_)
        }
    ));
    // The code used to turn the app on is spent: a replay is refused.
    send(
        &mut second,
        ClientMessage::LoginCode {
            code: code(&app, t),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut second).await,
        ServerMessage::SecondFactorNeeded {
            problem: Some(_),
            ..
        }
    ));
    // The next step's code (a clock a little ahead) works.
    send(
        &mut second,
        ClientMessage::LoginCode {
            code: code(&app, t + 30),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut second).await,
        ServerMessage::Welcome { .. }
    ));

    // Three wrong codes end a login.
    let (mut third, _) = password_login(&url, PASSWORD).await;
    for _ in 0..2 {
        send(
            &mut third,
            ClientMessage::LoginCode {
                code: "000000".into(),
            },
        )
        .await;
        assert!(matches!(
            recv(&mut third).await,
            ServerMessage::SecondFactorNeeded {
                problem: Some(_),
                ..
            }
        ));
    }
    send(
        &mut third,
        ClientMessage::LoginCode {
            code: "000000".into(),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut third).await,
        ServerMessage::Error { .. }
    ));

    // A backup code gets in once, and only once.
    let (mut fourth, _) = password_login(&url, PASSWORD).await;
    send(
        &mut fourth,
        ClientMessage::LoginCode {
            code: codes[0].clone(),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut fourth).await,
        ServerMessage::Welcome { .. }
    ));
    let (mut fifth, _) = password_login(&url, PASSWORD).await;
    send(
        &mut fifth,
        ClientMessage::LoginCode {
            code: codes[0].clone(),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut fifth).await,
        ServerMessage::SecondFactorNeeded {
            problem: Some(_),
            ..
        }
    ));
    // Another backup code turns the app off, from a logged-in app.
    assert!(matches!(
        security(
            &mut ws,
            SecurityRequest::TotpOff {
                code: codes[1].clone()
            }
        )
        .await,
        Ok(SecurityEvent::Status { status }) if !status.totp
    ));
    let (_, reply) = password_login(&url, PASSWORD).await;
    assert!(matches!(reply, ServerMessage::Welcome { .. }), "{reply:?}");
}

#[tokio::test]
async fn wrong_passwords_and_unknown_names_look_the_same() {
    let (url, _db) = start().await;
    // The client finds out at its own step: the server's answer to an
    // unknown name is made up to look like a real one, and the password
    // fails against it as a wrong one does.
    for name in ["Kim", "Nobody"] {
        let (mut ws, _) = connect_async(&url).await.unwrap();
        let (login, request) = hermod_opaque::login_start("not the password").unwrap();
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
        let ServerMessage::LoginChallenge { response } = recv(&mut ws).await else {
            panic!("{name}: no challenge")
        };
        assert_eq!(
            login.finish("not the password", &response).unwrap_err(),
            hermod_opaque::Error::WrongPassword,
            "{name}"
        );
        // A client that sends something anyway is refused the same way.
        send(
            &mut ws,
            ClientMessage::LoginFinish {
                finalization: vec![0; 64],
            },
        )
        .await;
        let ServerMessage::Error { message } = recv(&mut ws).await else {
            panic!()
        };
        assert!(
            message.contains("Wrong address or password"),
            "{name}: {message}"
        );
    }
}
