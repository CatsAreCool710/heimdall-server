//! An app logging in for someone with OAuth, against a real server.

use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use heimdall_proto::{AdminRequest, ClientMessage, PROTOCOL_VERSION, ServerMessage};
use heimdall_server::db::{Db, NewAccount};
use heimdall_server::{Config, serve};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::Value;
use sha2::Digest;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

const PASSWORD: &str = "test password";
const OOB: &str = "urn:ietf:wg:oauth:2.0:oob";
const VERIFIER: &str = "a-long-random-pkce-verifier-of-at-least-43-characters";

struct Site {
    base: String,
    http: reqwest::Client,
}

async fn start() -> Site {
    let db = Db::open_in_memory().await.unwrap();
    db.create_account("Root", PASSWORD, NewAccount::Active { admin: true })
        .await
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = Config {
        domain: "example.org".into(),
        ..Config::default()
    };
    tokio::spawn(serve(listener, config, db));
    let http = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();
    Site { base, http }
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
        let res = self
            .http
            .post(format!("{}/login", self.base))
            .form(&[("username", "Root"), ("password", PASSWORD)])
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
                .append_pair("redirect_uri", OOB)
                .append_pair("scope", scope)
                .append_pair("state", "xyz");
            if pkce {
                q.append_pair("code_challenge", &challenge())
                    .append_pair("code_challenge_method", "S256");
            }
        }
        url.to_string()
    }

    /// Approves the app in the browser and returns the code shown.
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
        assert!(page.contains("Approve Test app"), "{page}");
        let csrf = field(&page, "csrf");
        let done = self
            .http
            .post(url)
            .header("cookie", cookie)
            .form(&[("csrf", csrf.as_str()), ("decision", "allow")])
            .send()
            .await
            .unwrap();
        assert_eq!(done.status(), StatusCode::OK);
        let page = done.text().await.unwrap();
        let at = page.find("<code>").expect("a code on the page") + 6;
        page[at..at + page[at..].find("</code>").unwrap()].to_string()
    }

    async fn token(&self, app: &Value, code: &str) -> (StatusCode, Value) {
        let res = self
            .http
            .post(format!("{}/oauth/token", self.base))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", OOB),
                ("client_id", app["client_id"].as_str().unwrap()),
                ("client_secret", app["client_secret"].as_str().unwrap()),
                ("code_verifier", VERIFIER),
            ])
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
            r#"{{"client_name":"Test app","redirect_uris":"{OOB}","scopes":"read talk"}}"#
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
    assert_eq!(me["address"], "Root@example.org");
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
        if let Ok(ServerMessage::Welcome { admin, .. }) = serde_json::from_str(&text) {
            admin_seen = Some(admin);
        }
    }
    assert_eq!(admin_seen, Some(false));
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
                assert!(message.contains("admin rights"), "{message}");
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
            r#"{{"client_name":"Bad","redirect_uris":"{OOB}","scopes":"read write"}}"#
        ))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (_, app) = site
        .register(&format!(
            r#"{{"client_name":"Test app","redirect_uris":"{OOB}","scopes":"read"}}"#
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
        let page = res.text().await.unwrap();
        assert!(!page.contains("decision"), "{url} asked for approval");
        assert!(page.contains("not let in"), "{page}");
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
