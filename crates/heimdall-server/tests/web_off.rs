//! A server without the web pages: their addresses are not found, the
//! discovery document says so, and the apps still connect.

use futures_util::{SinkExt, StreamExt};
use heimdall_proto::PROTOCOL_VERSION;
use heimdall_server::db::Db;
use heimdall_server::{Config, serve};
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
    tokio::spawn(serve(listener, config, db));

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

    // The apps log in over the WebSocket as ever.
    let (mut ws, _) = connect_async(format!("ws://{addr}/ws")).await.unwrap();
    let login = serde_json::json!({
        "type": "login",
        "username": "Kim",
        "password": PASSWORD,
        "protocol": PROTOCOL_VERSION,
    });
    ws.send(Message::Text(login.to_string().into()))
        .await
        .unwrap();
    let reply = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .expect("no reply to the login")
        .expect("connection ended")
        .unwrap();
    let Message::Text(text) = reply else {
        panic!("not a text message: {reply:?}");
    };
    let reply: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
    assert_eq!(reply["type"], "welcome", "{reply}");
}
