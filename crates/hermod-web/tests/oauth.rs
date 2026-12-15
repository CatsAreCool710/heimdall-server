//! An app logging in for someone with OAuth, against a real server.

use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use hermod_proto::{
    AdminRequest, ClientMessage, DeviceCert, IdentityInfo, PROTOCOL_VERSION, RoomEvent,
    RoomRequest, ServerMessage,
};
use hermod_server::db::{Db, NewAccount};
use hermod_server::{Config, serve_with};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::Value;
use sha2::Digest;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const PASSWORD: &str = "test password";
/// Where the app waits: registered without a port, which the app picks
/// when it asks (RFC 8252, 7.3).
const LOOPBACK: &str = "http://127.0.0.1/callback";
const REDIRECT: &str = "http://127.0.0.1:54321/callback";
const VERIFIER: &str = "a-long-random-pkce-verifier-of-at-least-43-characters";

struct Site {
    base: String,
    http: reqwest::Client,
    db: Db,
}

/// A server with Root, an admin, and Kim, who is not.
async fn start() -> Site {
    let db = Db::open_in_memory().await.unwrap();
    db.create_account("Rae", PASSWORD, NewAccount::Active { admin: true }, false)
        .await
        .unwrap();
    db.create_user("Kim", PASSWORD).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = Config {
        domain: "example.org".into(),
        ..Config::default()
    };
    tokio::spawn(serve_with(
        listener,
        config,
        db.clone(),
        Some(hermod_web::pages(None)),
    ));
    let http = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();
    Site { base, http, db }
}

/// Where the browser is sent back to the app, and what with.
fn sent_back(res: &reqwest::Response) -> std::collections::BTreeMap<String, String> {
    assert!(res.status().is_redirection(), "{}", res.status());
    let to = res.headers()["location"].to_str().unwrap();
    assert!(to.starts_with(REDIRECT), "{to}");
    url::Url::parse(to)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

fn challenge() -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(VERIFIER.as_bytes()))
}

/// The value of the first hidden input called `name`.
fn field(page: &str, name: &str) -> String {
    let at = page
        .find(&format!("name=\"{name}\" value=\""))
        .unwrap_or_else(|| panic!("no {name} in {page}"));
    let rest = &page[at + name.len() + 15..];
    rest[..rest.find('"').unwrap()].to_string()
}

impl Site {
    async fn register(&self, body: &str) -> (StatusCode, Value) {
        let res = self
            .http
            .post(format!("{}/api/v1/apps", self.base))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        (res.status(), res.json_value().await)
    }

    async fn browser(&self) -> String {
        self.browser_as("Rae").await
    }

    async fn browser_as(&self, name: &str) -> String {
        // As the login page's script does: OPAQUE, then the form.
        let (login, request) = hermod_opaque::login_start(PASSWORD).unwrap();
        let answer = self
            .http
            .post(format!("{}/login/start", self.base))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({ "username": name, "request": hermod_proto::to_b64(&request) })
                    .to_string(),
            )
            .send()
            .await
            .unwrap()
            .json_value()
            .await;
        let response = hermod_proto::from_b64(answer["response"].as_str().unwrap()).unwrap();
        let finalization = hermod_proto::to_b64(&login.finish(PASSWORD, &response).unwrap());
        let res = self
            .http
            .post(format!("{}/login", self.base))
            .form(&[
                ("username", name),
                ("login_id", answer["id"].as_str().unwrap()),
                ("finalization", finalization.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let set = res.headers()["set-cookie"].to_str().unwrap();
        set.split(';').next().unwrap().to_string()
    }

    fn authorize_url(&self, client_id: &str, scope: &str, pkce: bool) -> String {
        let mut url = url::Url::parse(&format!("{}/oauth/authorize", self.base)).unwrap();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", client_id)
                .append_pair("redirect_uri", REDIRECT)
                .append_pair("scope", scope)
                .append_pair("state", "xyz");
            if pkce {
                q.append_pair("code_challenge", &challenge())
                    .append_pair("code_challenge_method", "S256");
            }
        }
        url.to_string()
    }

    /// Approves the app in the browser and returns the code it is sent
    /// back to the app with.
    async fn approve(&self, cookie: &str, url: &str) -> String {
        let page = self
            .http
            .get(url)
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let page = page.text().await.unwrap();
        assert!(page.contains("Allow Test app"), "{page}");
        let csrf = field(&page, "csrf");
        let done = self
            .http
            .post(url)
            .header("cookie", cookie)
            .form(&[("csrf", csrf.as_str()), ("decision", "allow")])
            .send()
            .await
            .unwrap();
        let back = sent_back(&done);
        assert_eq!(back.get("state").map(String::as_str), Some("xyz"));
        back.get("code").expect("a code for the app").clone()
    }

    async fn token(&self, app: &Value, code: &str) -> (StatusCode, Value) {
        let res = self
            .http
            .post(format!("{}/oauth/token", self.base))
            .form(
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", REDIRECT),
                    ("client_id", app["client_id"].as_str().unwrap()),
                    ("code_verifier", VERIFIER),
                ]
                .into_iter()
                // An app with no secret sends none.
                .chain(app["client_secret"].as_str().map(|s| ("client_secret", s)))
                .collect::<Vec<_>>(),
            )
            .send()
            .await
            .unwrap();
        (res.status(), res.json_value().await)
    }

    async fn me(&self, token: &str) -> (StatusCode, Value) {
        let res = self
            .http
            .get(format!("{}/api/v1/accounts/verify_credentials", self.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        (res.status(), res.json_value().await)
    }
}

trait JsonValue {
    async fn json_value(self) -> Value;
}

impl JsonValue for reqwest::Response {
    async fn json_value(self) -> Value {
        let text = self.text().await.unwrap();
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    }
}

#[tokio::test]
async fn an_app_logs_in_with_oauth() {
    let site = start().await;
    let meta: Value = site
        .http
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            site.base
        ))
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(meta["code_challenge_methods_supported"][0], "S256");

    let (status, app) = site
        .register(&format!(
            r#"{{"client_name":"Test app","redirect_uris":"{LOOPBACK}","scopes":"read talk"}}"#
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{app}");
    let client_id = app["client_id"].as_str().unwrap().to_string();

    // Not logged in: to the login page, and back here afterwards.
    let url = site.authorize_url(&client_id, "read talk", true);
    let res = site.http.get(&url).send().await.unwrap();
    assert!(res.status().is_redirection());
    let to = res.headers()["location"].to_str().unwrap();
    assert!(
        to.starts_with("/login?next=%2Foauth%2Fauthorize%3F"),
        "{to}"
    );

    let cookie = site.browser().await;
    let code = site.approve(&cookie, &url).await;
    let (status, token) = site.token(&app, &code).await;
    assert_eq!(status, StatusCode::OK, "{token}");
    assert_eq!(token["token_type"], "bearer");
    let access = token["access_token"].as_str().unwrap().to_string();
    // A code works once.
    let (status, _) = site.token(&app, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Root is an admin, but the app was not given admin.
    let (status, me) = site.me(&access).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["address"], "Rae@example.org");
    assert_eq!(me["admin"], false);

    let ws_url = format!("{}/ws", site.base.replace("http://", "ws://"));
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    let login = ClientMessage::TokenLogin {
        token: access.clone(),
        protocol: PROTOCOL_VERSION,
        device: None,
        key_device: None,
    };
    ws.send(Message::Text(login.to_json().into()))
        .await
        .unwrap();
    let mut admin_seen = None;
    while admin_seen.is_none() {
        let Some(Ok(Message::Text(text))) = ws.next().await else {
            panic!("connection ended");
        };
        if let Ok(ServerMessage::Welcome { role, .. }) = serde_json::from_str(&text) {
            admin_seen = Some(role);
        }
    }
    assert_eq!(admin_seen, Some(None));
    let admin = ClientMessage::Admin(AdminRequest::State);
    ws.send(Message::Text(admin.to_json().into()))
        .await
        .unwrap();
    loop {
        let Some(Ok(Message::Text(text))) = ws.next().await else {
            panic!("connection ended");
        };
        match serde_json::from_str(&text) {
            Ok(ServerMessage::Error { message }) => {
                assert!(message.contains("admin tasks"), "{message}");
                break;
            }
            Ok(ServerMessage::AdminState { .. }) => panic!("an app without admin got admin state"),
            _ => {}
        }
    }

    // The app gives its token back.
    let res = site
        .http
        .post(format!("{}/oauth/revoke", site.base))
        .form(&[
            ("token", access.as_str()),
            ("client_id", client_id.as_str()),
            ("client_secret", app["client_secret"].as_str().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (status, _) = site.me(&access).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // And its connection goes with it.
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Close(_) = msg {
                break;
            }
        }
    })
    .await;
    assert!(
        ended.is_ok(),
        "the app stayed connected after its token went"
    );
}

/// Registers an app, has `name` approve it for `scope`, and returns its
/// access token.
#[tokio::test]
async fn denying_an_app_is_said_plainly() {
    let site = start().await;
    let (_, app) = site
        .register(&format!(
            r#"{{"client_name":"Test app","redirect_uris":"{LOOPBACK}","scopes":"read"}}"#
        ))
        .await;
    let url = site.authorize_url(app["client_id"].as_str().unwrap(), "read", true);
    let cookie = site.browser().await;
    let page = site
        .http
        .get(&url)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let csrf = field(&page, "csrf");
    let res = site
        .http
        .post(&url)
        .header("cookie", &cookie)
        .form(&[("csrf", csrf.as_str()), ("decision", "deny")])
        .send()
        .await
        .unwrap();
    // The app hears it, and says it in its own words.
    let back = sent_back(&res);
    assert_eq!(back.get("error").map(String::as_str), Some("access_denied"));
    assert!(!back.contains_key("code"));
}

async fn app_token(site: &Site, name: &str, scope: &str) -> String {
    let (status, app) = site
        .register(&format!(
            r#"{{"client_name":"Test app","redirect_uris":"{LOOPBACK}","scopes":"{scope}","token_endpoint_auth_method":"none"}}"#
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{app}");
    let client_id = app["client_id"].as_str().unwrap().to_string();
    let cookie = site.browser_as(name).await;
    let code = site
        .approve(&cookie, &site.authorize_url(&client_id, scope, true))
        .await;
    let (status, token) = site.token(&app, &code).await;
    assert_eq!(status, StatusCode::OK, "{token}");
    token["access_token"].as_str().unwrap().to_string()
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn ws_send(ws: &mut Socket, msg: ClientMessage) {
    ws.send(Message::Text(msg.to_json().into())).await.unwrap();
}

/// The next message, past the room connection's `Ready`.
async fn ws_recv(ws: &mut Socket) -> ServerMessage {
    loop {
        let next = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for a message");
        let Some(Ok(Message::Text(text))) = next else {
            panic!("connection ended");
        };
        match ServerMessage::from_json(text.as_str()).unwrap() {
            ServerMessage::Room {
                event: RoomEvent::Ready { .. },
            } => continue,
            msg => return msg,
        }
    }
}

#[tokio::test]
async fn apps_may_talk_but_not_change_the_account() {
    let site = start().await;
    let access = app_token(&site, "Rae", "read talk").await;
    let ws_url = format!("{}/ws", site.base.replace("http://", "ws://"));
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    ws_send(
        &mut ws,
        ClientMessage::TokenLogin {
            token: access,
            protocol: PROTOCOL_VERSION,
            device: None,
            key_device: Some("rae-phone-01".into()),
        },
    )
    .await;
    assert!(matches!(
        ws_recv(&mut ws).await,
        ServerMessage::Welcome { .. }
    ));

    let identity = IdentityInfo {
        identity_key: vec![1; 32],
        inbox_key: vec![2; 32],
        signature: vec![3; 64],
    };
    let refused = [
        ClientMessage::SetIdentity {
            identity,
            replace: true,
            device: None,
            device_list: None,
        },
        ClientMessage::SetDevice {
            cert: DeviceCert {
                address: "rae@example.org".into(),
                device: "rae-phone-01".into(),
                key: vec![4; 32],
                signature: vec![5; 64],
            },
        },
        ClientMessage::VaultGet,
        ClientMessage::VaultPut {
            version: 0,
            data: b"sealed".to_vec(),
        },
        ClientMessage::RecoveryGet,
        ClientMessage::RecoveryPut {
            data: b"sealed".to_vec(),
        },
        ClientMessage::InboxAck { id: 1 },
        ClientMessage::LinkStart {
            message: b"spake".to_vec(),
        },
        ClientMessage::LinkFetch,
        ClientMessage::LinkAnswer {
            message: b"spake".to_vec(),
            sealed: b"secret".to_vec(),
        },
    ];
    for msg in refused {
        let name = format!("{msg:?}");
        ws_send(&mut ws, msg).await;
        match ws_recv(&mut ws).await {
            ServerMessage::Error { message } => {
                assert!(
                    message.contains("Apps you allowed from the web"),
                    "{name}: {message}"
                )
            }
            other => panic!("{name} was not refused: {other:?}"),
        }
    }
    assert_eq!(site.db.identity(1).await.unwrap(), None);

    // Talking is what it is for.
    ws_send(&mut ws, ClientMessage::EchoStart).await;
    assert!(matches!(
        ws_recv(&mut ws).await,
        ServerMessage::EchoGranted { .. }
    ));
    ws_send(
        &mut ws,
        ClientMessage::Room {
            request: RoomRequest::Directory {
                name: "Kim".into(),
                fresh: false,
                log_size: None,
            },
        },
    )
    .await;
    assert!(matches!(
        ws_recv(&mut ws).await,
        ServerMessage::Room {
            event: RoomEvent::DirectoryEntry { .. }
        }
    ));
}

/// A Hermod app logging in through the browser asks for `account`: the
/// page says plainly what that gives, and the token is traded once for a
/// device login that may set up the account, as a password login may.
#[tokio::test]
async fn the_account_scope_trades_once_for_a_full_device_login() {
    let site = start().await;
    let scope = "read talk account";
    let (status, app) = site
        .register(&format!(
            r#"{{"client_name":"Test app","redirect_uris":"{LOOPBACK}","scopes":"{scope}","token_endpoint_auth_method":"none"}}"#
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{app}");
    let client_id = app["client_id"].as_str().unwrap().to_string();
    let cookie = site.browser_as("Rae").await;
    let url = site.authorize_url(&client_id, scope, true);
    let page = site
        .http
        .get(&url)
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(page.contains("everything your password does"), "{page}");
    assert!(page.contains("Become one of your devices"), "{page}");
    let code = site.approve(&cookie, &url).await;
    let (status, token) = site.token(&app, &code).await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let access = token["access_token"].as_str().unwrap().to_string();

    let ws_url = format!("{}/ws", site.base.replace("http://", "ws://"));
    let login = |token: String| ClientMessage::TokenLogin {
        token,
        protocol: PROTOCOL_VERSION,
        device: Some("Rae's laptop".into()),
        key_device: Some("rae-laptop-01".into()),
    };
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    ws_send(&mut ws, login(access.clone())).await;
    let ServerMessage::Welcome { device_token, .. } = ws_recv(&mut ws).await else {
        panic!("no welcome");
    };
    let device_token = device_token.expect("a device token, as a password login gets");
    assert_ne!(device_token, access);

    // A device of the account's own: it may set the account up.
    ws_send(&mut ws, ClientMessage::VaultGet).await;
    if let ServerMessage::Error { message } = ws_recv(&mut ws).await {
        assert!(
            !message.contains("Apps you allowed from the web"),
            "{message}"
        );
    }
    ws_send(
        &mut ws,
        ClientMessage::SetIdentity {
            identity: IdentityInfo {
                identity_key: vec![1; 32],
                inbox_key: vec![2; 32],
                signature: vec![3; 64],
            },
            replace: true,
            device: None,
            device_list: None,
        },
    )
    .await;
    if let ServerMessage::Error { message } = ws_recv(&mut ws).await {
        assert!(
            !message.contains("Apps you allowed from the web"),
            "{message}"
        );
    }
    drop(ws);

    // The approval is used up; the device token stays.
    let (mut again, _) = connect_async(&ws_url).await.unwrap();
    ws_send(&mut again, login(access)).await;
    match ws_recv(&mut again).await {
        ServerMessage::Error { message } => {
            assert!(message.contains("no longer valid"), "{message}")
        }
        other => panic!("the approval worked twice: {other:?}"),
    }
    let (mut device, _) = connect_async(&ws_url).await.unwrap();
    ws_send(&mut device, login(device_token)).await;
    assert!(matches!(
        ws_recv(&mut device).await,
        ServerMessage::Welcome { .. }
    ));
}

/// Only an app on the person's own computer may ask to become one of
/// their devices: not one with a secret, nor one sent back to a website.
#[tokio::test]
async fn only_an_app_on_this_computer_may_ask_for_account() {
    let site = start().await;
    for body in [
        r#"{"client_name":"Web","redirect_uris":"https://app.example.net/cb","scopes":"read account","token_endpoint_auth_method":"none"}"#.to_string(),
        format!(
            r#"{{"client_name":"Secret","redirect_uris":"{LOOPBACK}","scopes":"read account"}}"#
        ),
    ] {
        let (status, answer) = site.register(&body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
    }
    let (status, answer) = site
        .register(r#"{"client_name":"Terminal","scopes":"read account","token_endpoint_auth_method":"none"}"#)
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// The account scope gives an app admin rights only if it asked for
/// them and the person approving is an admin.
#[tokio::test]
async fn the_account_scope_without_admin_gives_no_admin() {
    let site = start().await;
    let scope = "read talk account";
    let (_, app) = site
        .register(&format!(
            r#"{{"client_name":"Test app","redirect_uris":"{LOOPBACK}","scopes":"{scope}","token_endpoint_auth_method":"none"}}"#
        ))
        .await;
    let client_id = app["client_id"].as_str().unwrap().to_string();
    let cookie = site.browser_as("Rae").await;
    let url = site.authorize_url(&client_id, scope, true);
    let code = site.approve(&cookie, &url).await;
    let (_, token) = site.token(&app, &code).await;
    let access = token["access_token"].as_str().unwrap().to_string();
    let ws_url = format!("{}/ws", site.base.replace("http://", "ws://"));
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    ws_send(
        &mut ws,
        ClientMessage::TokenLogin {
            token: access,
            protocol: PROTOCOL_VERSION,
            device: Some("Rae's laptop".into()),
            key_device: Some("rae-laptop-02".into()),
        },
    )
    .await;
    let ServerMessage::Welcome { device_token, .. } = ws_recv(&mut ws).await else {
        panic!("no welcome");
    };
    let (status, me) = site.me(&device_token.unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["admin"], false, "{me}");
}

#[tokio::test]
async fn admin_is_not_granted_to_someone_who_is_not_one() {
    let site = start().await;
    let access = app_token(&site, "Kim", "read talk admin").await;
    let (status, me) = site.me(&access).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["admin"], false);
    // Made an admin later: the app, approved before, still is not one.
    assert!(site.db.set_admin("Kim", true).await.unwrap());
    let (_, me) = site.me(&access).await;
    assert_eq!(me["admin"], false, "{me}");
}

#[tokio::test]
async fn apps_get_only_what_they_registered_and_must_use_pkce() {
    let site = start().await;
    let (status, _) = site
        .register(r#"{"client_name":"Bad","redirect_uris":"http://app.example.net/cb"}"#)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = site
        .register(&format!(
            r#"{{"client_name":"Bad","redirect_uris":"{LOOPBACK}","scopes":"read write"}}"#
        ))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (_, app) = site
        .register(&format!(
            r#"{{"client_name":"Test app","redirect_uris":"{LOOPBACK}","scopes":"read"}}"#
        ))
        .await;
    let client_id = app["client_id"].as_str().unwrap();
    let cookie = site.browser().await;
    for url in [
        site.authorize_url(client_id, "read talk", true),
        site.authorize_url(client_id, "read", false),
    ] {
        let res = site
            .http
            .get(&url)
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        // Refused without asking: back to the app with an error.
        let back = sent_back(&res);
        assert!(back.contains_key("error"), "{url}: {back:?}");
        assert!(!back.contains_key("code"), "{url}");
    }

    // Forms from elsewhere are refused.
    let url = site.authorize_url(client_id, "read", true);
    let res = site
        .http
        .post(&url)
        .header("cookie", &cookie)
        .form(&[("csrf", "wrong"), ("decision", "allow")])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}
