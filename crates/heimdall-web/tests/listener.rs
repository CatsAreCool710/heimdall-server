//! The web pages on a listener of their own: there, and not beside the
//! WebSocket, which stays where it was.

use futures_util::{SinkExt, StreamExt};
use heimdall_proto::PROTOCOL_VERSION;
use heimdall_server::db::Db;
use heimdall_server::{Config, serve_with};
use reqwest::StatusCode;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const PASSWORD: &str = "test password";

async fn status(url: String) -> StatusCode {
    reqwest::get(url).await.unwrap().status()
}

#[tokio::test]
async fn web_pages_on_their_own_listener() {
    let db = Db::open_in_memory().await.unwrap();
    db.create_user("Kim", PASSWORD).await.unwrap();
    let main = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (main_addr, web_addr) = (main.local_addr().unwrap(), web.local_addr().unwrap());
    let config = Config {
        domain: "example.org".into(),
        ..Config::default()
    };
    tokio::spawn(serve_with(
        main,
        config,
        db,
        Some(heimdall_web::pages(Some(web))),
    ));

    for path in [
        "/",
        "/login",
        "/signup",
        "/style.css",
        "/.well-known/oauth-authorization-server",
    ] {
        assert_eq!(
            status(format!("http://{web_addr}{path}")).await,
            StatusCode::OK,
            "{path} on the web listener"
        );
        assert_eq!(
            status(format!("http://{main_addr}{path}")).await,
            StatusCode::NOT_FOUND,
            "{path} on the main listener"
        );
    }
    // The page that is not found there is the pages' own.
    let page = reqwest::get(format!("http://{web_addr}/nowhere"))
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::NOT_FOUND);
    assert!(page.text().await.unwrap().contains("Page not found"));

    // The WebSocket and discovery stay on the main listener only.
    assert_eq!(
        status(format!("http://{web_addr}/.well-known/heimdall")).await,
        StatusCode::NOT_FOUND
    );
    assert!(connect_async(format!("ws://{web_addr}/ws")).await.is_err());
    let doc = reqwest::get(format!("http://{main_addr}/.well-known/heimdall"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let doc: serde_json::Value = serde_json::from_str(&doc).unwrap();
    assert_eq!(doc["web_login"], true, "{doc}");
    assert!(doc["oauth"].is_string(), "{doc}");

    let (mut ws, _) = connect_async(format!("ws://{main_addr}/ws")).await.unwrap();
    // A password login starts there: the server answers with its OPAQUE
    // challenge.
    let (_, request) = heimdall_opaque::login_start(PASSWORD).unwrap();
    let login = heimdall_proto::ClientMessage::LoginStart {
        username: "Kim".into(),
        request,
        protocol: PROTOCOL_VERSION,
        device: None,
        key_device: None,
    };
    ws.send(Message::Text(login.to_json().into()))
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
    assert_eq!(reply["type"], "login_challenge", "{reply}");
}
