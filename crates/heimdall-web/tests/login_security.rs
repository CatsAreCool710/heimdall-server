//! Logging in on the web pages: scripts only where passwords are typed,
//! the authenticator app as a second step, passkeys, logging a browser in
//! from the app, and apps approved with a code (RFC 8628).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use heimdall_proto::{
    ClientMessage, PROTOCOL_VERSION, SecurityEvent, SecurityRequest, ServerMessage,
};
use heimdall_server::db::{Db, GrantKind};
use heimdall_server::{Config, serve_with};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

const PASSWORD: &str = "test password";

struct Site {
    base: String,
    port: u16,
    db: Db,
    http: reqwest::Client,
    /// Each request comes from an address of its own (the server believes
    /// X-Real-IP from this computer), so these tests stay under the
    /// per-address limits that other tests check.
    addresses: std::sync::atomic::AtomicU32,
}

/// A browser: its cookie and CSRF value, once logged in.
#[derive(Default)]
struct Browser {
    cookie: String,
    csrf: String,
}

async fn start() -> Site {
    let db = Db::open_in_memory().await.unwrap();
    db.create_user("Kim", PASSWORD).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Passkeys need a host name, not an IP address: the pages are told
    // they are at localhost.
    let config = Config {
        domain: "example.org".into(),
        websocket_url: Some(format!("ws://localhost:{port}/ws")),
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
        ..Config::default()
    };
    tokio::spawn(serve_with(
        listener,
        config,
        db.clone(),
        Some(heimdall_web::pages(None)),
    ));
    let http = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();
    Site {
        base: format!("http://127.0.0.1:{port}"),
        port,
        db,
        http,
        addresses: Default::default(),
    }
}

impl Site {
    fn address(&self) -> String {
        let n = self
            .addresses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("10.{}.{}.1", n / 250, n % 250)
    }

    async fn get(&self, path: &str, who: Option<&Browser>) -> reqwest::Response {
        let mut req = self
            .http
            .get(format!("{}{path}", self.base))
            .header("x-real-ip", self.address());
        if let Some(b) = who {
            req = req.header("cookie", &b.cookie);
        }
        req.send().await.unwrap()
    }

    async fn post(
        &self,
        path: &str,
        who: Option<&Browser>,
        form: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut req = self
            .http
            .post(format!("{}{path}", self.base))
            .header("x-real-ip", self.address())
            .form(form);
        if let Some(b) = who {
            req = req.header("cookie", &b.cookie);
        }
        req.send().await.unwrap()
    }

    async fn json(&self, path: &str, who: Option<&Browser>, body: Value) -> (StatusCode, Value) {
        let mut req = self
            .http
            .post(format!("{}{path}", self.base))
            .header("x-real-ip", self.address())
            .header("content-type", "application/json")
            .body(body.to_string());
        if let Some(b) = who {
            req = req.header("cookie", &b.cookie);
        }
        let res = req.send().await.unwrap();
        let status = res.status();
        let cookie = res
            .headers()
            .get("set-cookie")
            .map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string());
        let mut answer: Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
        if let Some(cookie) = cookie {
            answer["cookie"] = json!(cookie);
        }
        (status, answer)
    }

    /// The password step of a login, as the login page's script does it:
    /// the answer to the form.
    async fn password_step(&self, name: &str) -> reqwest::Response {
        let (login, request) = heimdall_opaque::login_start(PASSWORD).unwrap();
        let (status, answer) = self
            .json(
                "/login/start",
                None,
                json!({ "username": name, "request": heimdall_proto::to_b64(&request) }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let response = heimdall_proto::from_b64(answer["response"].as_str().unwrap()).unwrap();
        let finalization = heimdall_proto::to_b64(&login.finish(PASSWORD, &response).unwrap());
        self.post(
            "/login",
            None,
            &[
                ("username", name),
                ("login_id", answer["id"].as_str().unwrap()),
                ("finalization", &finalization),
            ],
        )
        .await
    }

    /// A logged-in browser from a response that set its session cookie.
    async fn browser(&self, res: reqwest::Response) -> Browser {
        assert_eq!(
            res.status(),
            StatusCode::SEE_OTHER,
            "{}",
            res.text().await.unwrap()
        );
        let cookie = res
            .headers()
            .get_all("set-cookie")
            .iter()
            .map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string())
            .find(|c| c.starts_with("__Host-heimdall="))
            .expect("a session cookie");
        self.with_cookie(cookie).await
    }

    async fn with_cookie(&self, cookie: String) -> Browser {
        let mut b = Browser {
            cookie,
            csrf: String::new(),
        };
        let page = self.get("/account", Some(&b)).await.text().await.unwrap();
        b.csrf = hidden(&page, "csrf");
        b
    }
}

/// The value of the first hidden input called `name`.
fn hidden(page: &str, name: &str) -> String {
    let at = page
        .find(&format!("name=\"{name}\" value=\""))
        .unwrap_or_else(|| panic!("no {name} in {page}"));
    let rest = &page[at + name.len() + 15..];
    rest[..rest.find('"').unwrap()].to_string()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn only_the_password_pages_run_scripts() {
    let site = start().await;
    let kim = site.browser(site.password_step("Kim").await).await;
    site.db
        .set_signup_mode(heimdall_proto::SignupMode::Open)
        .await
        .unwrap();
    let script_pages = ["/login", "/signup", "/account/password"];
    for path in [
        "/",
        "/login",
        "/signup",
        "/account",
        "/account/password",
        "/login/app",
        "/device",
        "/nowhere",
    ] {
        // The login and sign-up pages send a logged-in browser on: look at
        // them logged out.
        let who = (!matches!(path, "/login" | "/signup")).then_some(&kim);
        let res = site.get(path, who).await;
        let csp = res.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .to_string();
        let page = res.text().await.unwrap();
        if script_pages.contains(&path) {
            assert!(
                csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
                "{path}: {csp}"
            );
            assert!(csp.contains("default-src 'none'"), "{path}: {csp}");
            assert!(
                page.contains("<script src=\"/assets/opaque.js?v="),
                "{path}"
            );
            assert!(page.contains("integrity=\"sha384-"), "{path}");
            assert!(page.contains("<noscript>"), "{path}");
        } else {
            assert!(!csp.contains("script-src"), "{path}: {csp}");
            assert!(!page.contains("<script"), "{path}");
        }
    }
    // Without the script, the login page says so and offers the app.
    let page = site.get("/login", None).await.text().await.unwrap();
    assert!(page.contains("needs JavaScript"), "{page}");
    assert!(page.contains("href=\"/login/app\""), "{page}");
    // A form sent without the script's fields is not a login.
    let page = site
        .post(
            "/login",
            None,
            &[("username", "Kim"), ("password", PASSWORD)],
        )
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("needs JavaScript"), "{page}");

    // The scripts come from here, with the hashes the pages name.
    let page = site.get("/login", None).await.text().await.unwrap();
    for (path, kind) in [
        ("/assets/opaque.js", "text/javascript"),
        ("/assets/password.js", "text/javascript"),
        ("/assets/opaque_bg.wasm", "application/wasm"),
    ] {
        let at = page.find(&format!("{path}?v=")).unwrap();
        let url = &page[at..at + page[at..].find('"').unwrap()];
        let res = site.get(url, None).await;
        assert!(
            res.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with(kind)
        );
        let bytes = res.bytes().await.unwrap();
        use base64::Engine;
        use sha2::Digest;
        let hash = base64::engine::general_purpose::STANDARD.encode(sha2::Sha384::digest(&bytes));
        assert!(page.contains(&format!("sha384-{hash}")), "{path}");
    }
}

#[tokio::test]
async fn authenticator_app_on_the_web() {
    let site = start().await;
    let kim = site.browser(site.password_step("Kim").await).await;
    let page = site
        .post(
            "/account/totp",
            Some(&kim),
            &[("csrf", &kim.csrf), ("action", "start")],
        )
        .await
        .text()
        .await
        .unwrap();
    // The secret as text, a QR code, and the link.
    let at = page.find("id=\"totp-secret\">").unwrap() + 17;
    let secret = page[at..at + page[at..].find('<').unwrap()].replace(' ', "");
    assert!(
        page.contains("aria-label=\"QR code of the same secret\""),
        "{page}"
    );
    assert!(page.contains("otpauth://totp/"), "{page}");
    let app = totp_rs::Builder::new()
        .with_secret(totp_rs::Secret::try_from_base32(&secret).unwrap())
        .build()
        .unwrap();
    let code = |t: u64| app.generate(t).to_string();
    // A wrong code shows the same secret again, with the problem.
    let page = site
        .post(
            "/account/totp",
            Some(&kim),
            &[
                ("csrf", &kim.csrf),
                ("action", "confirm"),
                ("code", &code(now() + 900)),
            ],
        )
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("id=\"totp-code-error\""), "{page}");
    let page = site
        .post(
            "/account/totp",
            Some(&kim),
            &[
                ("csrf", &kim.csrf),
                ("action", "confirm"),
                ("code", &code(now())),
            ],
        )
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("Your backup codes"), "{page}");
    let codes: Vec<String> = page
        .split("<li>")
        .skip(1)
        .map(|li| li[..li.find('<').unwrap()].to_string())
        .filter(|c| c.len() > 6)
        .collect();
    assert_eq!(codes.len(), heimdall_server::db::BACKUP_CODES, "{page}");

    // Now a password login asks for a code.
    let page = site.password_step("Kim").await.text().await.unwrap();
    assert!(page.contains("Code from your authenticator app"), "{page}");
    let id = hidden(&page, "id");
    let page = site
        .post("/login/code", None, &[("id", &id), ("code", "000000")])
        .await
        .text()
        .await
        .unwrap();
    assert!(
        page.contains("aria-describedby=\"code-hint code-error\" aria-invalid=\"true\""),
        "{page}"
    );
    let res = site
        .post("/login/code", None, &[("id", &id), ("code", &codes[0])])
        .await;
    site.browser(res).await;
    // That backup code is used up.
    let page = site.password_step("Kim").await.text().await.unwrap();
    let id = hidden(&page, "id");
    let res = site
        .post("/login/code", None, &[("id", &id), ("code", &codes[0])])
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    // The app's next code works (a clock a little ahead).
    let res = site
        .post(
            "/login/code",
            None,
            &[("id", &id), ("code", &code(now() + 30))],
        )
        .await;
    site.browser(res).await;
}

#[tokio::test]
async fn passkeys_log_in_without_a_password() {
    let site = start().await;
    let origin = Url::parse(&format!("http://localhost:{}", site.port)).unwrap();
    let kim = site.browser(site.password_step("Kim").await).await;
    let mut authenticator = SoftPasskey::new(true);

    let (status, start) = site
        .json(
            "/account/passkeys/start",
            Some(&kim),
            json!({ "csrf": kim.csrf }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let options: CreationChallengeResponse =
        serde_json::from_value(start["options"].clone()).unwrap();
    let credential = authenticator
        .do_registration(origin.clone(), options)
        .unwrap();
    let (status, done) = site
        .json(
            "/account/passkeys/finish",
            Some(&kim),
            json!({ "csrf": kim.csrf, "id": start["id"], "name": "Test key", "credential": credential }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    // The first second factor brings backup codes.
    assert_eq!(done["backup_codes"].as_array().unwrap().len(), 10, "{done}");
    let page = site.get("/account", Some(&kim)).await.text().await.unwrap();
    assert!(page.contains("Remove passkey Test key"), "{page}");

    // Log in with it alone. The test authenticator cannot pick a passkey
    // by itself (it has no discoverable ones), so it is told which, and
    // its answer gets the account's handle, as a discoverable one gives;
    // the handle is not part of what the passkey signs.
    let cred_id = serde_json::to_value(&credential).unwrap()["rawId"].clone();
    let kim_id = site.db.find_user("Kim").await.unwrap().unwrap().id;
    let handle = uuid_bytes(&site.db.webauthn_id(kim_id).await.unwrap());
    let log_in = |mut start: Value, authenticator: &mut SoftPasskey| {
        start["options"]["publicKey"]["allowCredentials"] =
            json!([{ "type": "public-key", "id": cred_id }]);
        let options: RequestChallengeResponse =
            serde_json::from_value(start["options"].clone()).unwrap();
        let answer = authenticator
            .do_authentication(origin.clone(), options)
            .unwrap();
        let mut answer = serde_json::to_value(answer).unwrap();
        answer["response"]["userHandle"] = json!(heimdall_proto::to_b64(&handle));
        json!({ "id": start["id"], "credential": answer })
    };
    let (status, start) = site.json("/login/passkey/start", None, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    assert!(
        start["options"]["publicKey"]["allowCredentials"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "any passkey of the site may answer: {start}"
    );
    let (status, done) = site
        .json(
            "/login/passkey/finish",
            None,
            log_in(start, &mut authenticator),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["redirect"], "/account");
    let again = site
        .with_cookie(done["cookie"].as_str().unwrap().to_string())
        .await;
    assert!(!again.csrf.is_empty());

    // A password login now needs a backup code as its second step.
    let page = site.password_step("Kim").await.text().await.unwrap();
    assert!(page.contains("Backup code"), "{page}");

    // Removed, it logs in no more.
    let kim_status = site
        .db
        .security_status(site.db.find_user("Kim").await.unwrap().unwrap().id)
        .await
        .unwrap();
    let id = kim_status.passkeys[0].id.to_string();
    site.post(
        "/account/passkeys/remove",
        Some(&kim),
        &[("csrf", &kim.csrf), ("id", &id)],
    )
    .await;
    let (_, start) = site.json("/login/passkey/start", None, json!({})).await;
    let (status, _) = site
        .json(
            "/login/passkey/finish",
            None,
            log_in(start, &mut authenticator),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

fn uuid_bytes(text: &str) -> Vec<u8> {
    webauthn_rs::prelude::Uuid::parse_str(text)
        .unwrap()
        .as_bytes()
        .to_vec()
}

/// Logs in over the WebSocket, as the app does.
async fn app(
    site: &Site,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{}/ws", site.port))
        .await
        .unwrap();
    let (login, request) = heimdall_opaque::login_start(PASSWORD).unwrap();
    let send = |m: ClientMessage| Message::Text(m.to_json().into());
    ws.send(send(ClientMessage::LoginStart {
        username: "Kim".into(),
        request,
        protocol: PROTOCOL_VERSION,
        device: None,
        key_device: None,
    }))
    .await
    .unwrap();
    let ServerMessage::LoginChallenge { response } = next(&mut ws).await else {
        panic!()
    };
    let finalization = login.finish(PASSWORD, &response).unwrap();
    ws.send(send(ClientMessage::LoginFinish { finalization }))
        .await
        .unwrap();
    assert!(matches!(next(&mut ws).await, ServerMessage::Welcome { .. }));
    ws
}

async fn next<S>(ws: &mut S) -> ServerMessage
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("a message in time")
            .unwrap()
            .unwrap();
        if let Message::Text(t) = msg {
            match ServerMessage::from_json(t.as_str()).unwrap() {
                ServerMessage::Notice { .. }
                | ServerMessage::Devices { .. }
                | ServerMessage::Room { .. } => {}
                m => return m,
            }
        }
    }
}

#[tokio::test]
async fn the_app_lets_a_browser_in() {
    let site = start().await;
    let res = site.post("/login/app", None, &[]).await;
    let waiting = res.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let page = res.text().await.unwrap();
    assert!(!page.contains("<script"));
    let at = page.find("user-code\">").unwrap() + 11;
    let code = page[at..at + 9].to_string();
    let browser = Browser {
        cookie: waiting,
        csrf: String::new(),
    };
    // Not yet.
    let page = site
        .post("/login/app/continue", Some(&browser), &[("code", &code)])
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("Not approved yet"), "{page}");

    let mut ws = app(&site).await;
    let request = ClientMessage::Security {
        request: SecurityRequest::ApproveBrowser {
            code: "nope-nope".into(),
        },
    };
    ws.send(Message::Text(request.to_json().into()))
        .await
        .unwrap();
    assert!(matches!(next(&mut ws).await, ServerMessage::Error { .. }));
    // Typed as people type it: lower case, no dash.
    let request = ClientMessage::Security {
        request: SecurityRequest::ApproveBrowser {
            code: code.replace('-', " ").to_lowercase(),
        },
    };
    ws.send(Message::Text(request.to_json().into()))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ws).await,
        ServerMessage::Security {
            event: SecurityEvent::BrowserApproved
        }
    );
    let res = site
        .post("/login/app/continue", Some(&browser), &[("code", &code)])
        .await;
    site.browser(res).await;
    // The code is used up.
    let page = site
        .post("/login/app/continue", Some(&browser), &[("code", &code)])
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("expired or was used"), "{page}");
}

#[tokio::test]
async fn apps_log_in_with_a_code_approved_on_the_web() {
    let site = start().await;
    // An app with no redirect address: it only logs in with a code.
    let (status, app) = site
        .json(
            "/api/v1/apps",
            None,
            json!({ "client_name": "Terminal app", "scopes": "read talk admin account", "token_endpoint_auth_method": "none" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{app}");
    let client_id = app["client_id"].as_str().unwrap().to_string();
    // The old copy-the-code address is gone.
    let (status, _) = site
        .json(
            "/api/v1/apps",
            None,
            json!({ "client_name": "Old", "redirect_uris": "urn:ietf:wg:oauth:2.0:oob" }),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let meta: Value = site
        .get("/.well-known/oauth-authorization-server", None)
        .await
        .json_value()
        .await;
    assert!(
        meta["device_authorization_endpoint"]
            .as_str()
            .unwrap()
            .ends_with("/oauth/device")
    );

    async fn ask(site: &Site, client_id: &str, scope: &str) -> reqwest::Response {
        let form = [("client_id", client_id), ("scope", scope)];
        site.post("/oauth/device", None, &form).await
    }
    let res = ask(&site, &client_id, "read talk").await;
    assert_eq!(res.status(), StatusCode::OK);
    let grant = res.json_value().await;
    assert_eq!(grant["interval"], 5);
    assert_eq!(grant["expires_in"], 900);
    let code = grant["user_code"].as_str().unwrap().to_string();
    assert!(
        grant["verification_uri_complete"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/device?code={code}"))
    );
    let device_code = grant["device_code"].as_str().unwrap().to_string();
    async fn poll(site: &Site, client_id: &str, device_code: String) -> (StatusCode, Value) {
        let form = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code.as_str()),
            ("client_id", client_id),
        ];
        let res = site.post("/oauth/token", None, &form).await;
        (res.status(), res.json_value().await)
    }
    let (status, answer) = poll(&site, &client_id, device_code.clone()).await;
    assert_eq!(
        (status, answer["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("authorization_pending"))
    );
    let (_, answer) = poll(&site, &client_id, device_code.clone()).await;
    assert_eq!(answer["error"], "slow_down");

    // The person approves it, logged in on the web.
    let kim = site.browser(site.password_step("Kim").await).await;
    let res = site
        .get(&format!("/device?code={}", code.to_lowercase()), Some(&kim))
        .await;
    let page = res.text().await.unwrap();
    assert!(page.contains("Terminal app"), "{page}");
    assert!(
        !page.contains("Manage this server"),
        "Kim is no admin: {page}"
    );
    let page = site
        .post(
            "/device",
            Some(&kim),
            &[
                ("csrf", &kim.csrf),
                ("code", &code),
                ("decision", "approve"),
            ],
        )
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("Approved"), "{page}");
    let (status, answer) = poll(&site, &client_id, device_code.clone()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["token_type"], "bearer");
    assert_eq!(answer["scope"], "read talk");
    let token = answer["access_token"].as_str().unwrap();
    let me = site
        .http
        .get(format!("{}/api/v1/accounts/verify_credentials", site.base))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(me["username"], "Kim");
    // Used up.
    let (_, answer) = poll(&site, &client_id, device_code).await;
    assert_eq!(answer["error"], "expired_token");

    // Denied.
    let grant = ask(&site, &client_id, "read").await.json_value().await;
    let code = grant["user_code"].as_str().unwrap();
    site.post(
        "/device",
        Some(&kim),
        &[("csrf", &kim.csrf), ("code", code), ("decision", "deny")],
    )
    .await;
    let (_, answer) = poll(
        &site,
        &client_id,
        grant["device_code"].as_str().unwrap().to_string(),
    )
    .await;
    assert_eq!(answer["error"], "access_denied");

    // Expired.
    let (secret, _) = site
        .db
        .create_grant(GrantKind::App, Some(&client_id), "read", -1)
        .await
        .unwrap();
    let (_, answer) = poll(&site, &client_id, secret).await;
    assert_eq!(answer["error"], "expired_token");

    // An app asking to become one of your devices is warned about here
    // as on the authorize page.
    let grant = ask(&site, &client_id, "read talk account")
        .await
        .json_value()
        .await;
    let code = grant["user_code"].as_str().unwrap();
    let page = site
        .get(&format!("/device?code={code}"), Some(&kim))
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("everything your password does"), "{page}");

    // Logged out, the approval page sends you to log in and back.
    let res = site.get("/device?code=BCDF-GHJK", None).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        res.headers()["location"],
        "/login?next=%2Fdevice%3Fcode%3DBCDF-GHJK"
    );
}

trait JsonValue {
    async fn json_value(self) -> Value;
}

impl JsonValue for reqwest::Response {
    async fn json_value(self) -> Value {
        let text = self.text().await.unwrap();
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("not JSON: {text}"))
    }
}
