//! A server without the web pages: their addresses are not found, the
//! discovery document says so, and the apps still connect.

use futures_util::{SinkExt, StreamExt};
use heimdall_proto::PROTOCOL_VERSION;
use heimdall_server::db::Db;
use heimdall_server::{Config, serve_with};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const PASSWORD: &str = "test password";

/// The web pages' addresses, and the OAuth endpoints with them.
const WEB_PATHS: [&str; 8] = [
    "/",
    "/login",
    "/signup",
    "/account",
    "/admin",
    "/style.css",
    "/oauth/authorize",
    "/.well-known/oauth-authorization-server",
];

#[tokio::test]
async fn without_web_pages_only_the_apps_way_in_is_there() {
    let db = Db::open_in_memory().await.unwrap();
    db.create_user("Kim", PASSWORD).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Config {
        domain: "example.org".into(),
        ..Config::default()
    };
    tokio::spawn(serve_with(listener, config, db, None));

    for path in WEB_PATHS {
        let res = reqwest::get(format!("http://{addr}{path}")).await.unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
    }

    let doc = reqwest::get(format!("http://{addr}/.well-known/heimdall"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(doc["web_login"], false, "{doc}");
    assert!(doc["web"].is_null(), "{doc}");
    assert!(doc["oauth"].is_null(), "{doc}");
    assert_eq!(doc["domain"], "example.org");

    // The apps log in over the WebSocket as ever, with OPAQUE.
    let (mut ws, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let (login, request) = heimdall_opaque::login_start(PASSWORD).unwrap();
    let start = heimdall_proto::ClientMessage::LoginStart {
        username: "Kim".into(),
        request,
        protocol: PROTOCOL_VERSION,
        device: None,
        key_device: None,
    };
    ws.send(Message::Text(start.to_json().into()))
        .await
        .unwrap();
    async fn reply<S>(ws: &mut S) -> serde_json::Value
    where
        S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
    {
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("no reply to the login")
            .expect("connection ended")
            .unwrap();
        let Message::Text(text) = reply else {
            panic!("not a text message: {reply:?}");
        };
        serde_json::from_str(text.as_str()).unwrap()
    }
    let challenge = reply(&mut ws).await;
    assert_eq!(challenge["type"], "login_challenge", "{challenge}");
    let response = heimdall_proto::from_b64(challenge["response"].as_str().unwrap()).unwrap();
    let finalization = login.finish(PASSWORD, &response).unwrap();
    let finish = heimdall_proto::ClientMessage::LoginFinish { finalization };
    ws.send(Message::Text(finish.to_json().into()))
        .await
        .unwrap();
    let welcome = reply(&mut ws).await;
    assert_eq!(welcome["type"], "welcome", "{welcome}");
}
