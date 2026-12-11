//! Drives the web pages over HTTP against a real server.

use heimdall_proto::SignupMode;
use heimdall_server::db::{Db, NewAccount};
use heimdall_server::{Config, serve_with};
use reqwest::StatusCode;
use reqwest::redirect::Policy;

const PASSWORD: &str = "test password";

struct Site {
    base: String,
    db: Db,
    http: reqwest::Client,
}

async fn start() -> Site {
    let db = Db::open_in_memory().await.unwrap();
    // Root owns the server, and so is an admin too.
    db.create_account("Root", PASSWORD, NewAccount::Active { admin: true })
        .await
        .unwrap();
    db.set_owner("Root", true).await.unwrap();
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
        Some(heimdall_web::pages(None)),
    ));
    // Cookies are handled by hand: the session cookie is Secure, and the
    // test server is plain HTTP.
    let http = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();
    Site { base, db, http }
}

/// A logged-in browser: its cookie and its CSRF value.
struct Browser {
    cookie: String,
    csrf: String,
}

impl Site {
    async fn get(&self, path: &str, who: Option<&Browser>) -> (StatusCode, String) {
        let mut req = self.http.get(format!("{}{path}", self.base));
        if let Some(b) = who {
            req = req.header("cookie", &b.cookie);
        }
        let res = req.send().await.unwrap();
        (res.status(), res.text().await.unwrap())
    }

    async fn post(
        &self,
        path: &str,
        who: Option<&Browser>,
        form: &[(&str, &str)],
    ) -> reqwest::Response {
        let mut req = self.http.post(format!("{}{path}", self.base)).form(form);
        if let Some(b) = who {
            req = req.header("cookie", &b.cookie);
        }
        req.send().await.unwrap()
    }

    /// POSTs JSON, as the pages' script does; the status and the answer.
    async fn json(
        &self,
        path: &str,
        who: Option<&Browser>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body.to_string());
        if let Some(b) = who {
            req = req.header("cookie", &b.cookie);
        }
        let res = req.send().await.unwrap();
        let status = res.status();
        let text = res.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or_else(|_| panic!("not JSON: {text}")),
        )
    }

    /// Sends the login form as the page's script does: the OPAQUE login
    /// first, then the form with its last message and no password.
    async fn try_log_in(&self, name: &str, password: &str) -> reqwest::Response {
        let (login, request) = heimdall_opaque::login_start(password).unwrap();
        let (status, answer) = self
            .json(
                "/login/start",
                None,
                serde_json::json!({ "username": name, "request": heimdall_proto::to_b64(&request) }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let response = heimdall_proto::from_b64(answer["response"].as_str().unwrap()).unwrap();
        // A wrong password shows here, in the browser; send something
        // anyway, as a broken page might, to hear the server refuse it.
        let finalization = login
            .finish(password, &response)
            .unwrap_or_else(|_| vec![0; 64]);
        let finalization = heimdall_proto::to_b64(&finalization);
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

    async fn log_in(&self, name: &str) -> Browser {
        let res = self.try_log_in(name, PASSWORD).await;
        self.browser(res).await
    }

    /// The browser a login answered with a session cookie is.
    async fn browser(&self, res: reqwest::Response) -> Browser {
        assert_eq!(
            res.status(),
            StatusCode::SEE_OTHER,
            "login failed: {}",
            res.text().await.unwrap()
        );
        let set = res.headers()["set-cookie"].to_str().unwrap().to_string();
        for part in [
            "__Host-heimdall=",
            "Secure",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
        ] {
            assert!(set.contains(part), "cookie lacks {part}: {set}");
        }
        let cookie = set.split(';').next().unwrap().to_string();
        let mut browser = Browser {
            cookie,
            csrf: String::new(),
        };
        let (_, page) = self.get("/account", Some(&browser)).await;
        browser.csrf = field(&page, "csrf");
        browser
    }
}

/// The value of the first hidden input called `name`.
fn field(page: &str, name: &str) -> String {
    let at = page
        .find(&format!("name=\"{name}\" value=\""))
        .unwrap_or_else(|| panic!("no {name} in {page}"));
    let rest = &page[at + name.len() + 15..];
    rest[..rest.find('"').unwrap()].to_string()
}

/// Every page says Heimdall is experimental, error pages included.
#[tokio::test]
async fn every_page_says_it_is_experimental() {
    let site = start().await;
    for path in ["/", "/login", "/signup", "/no-such-page"] {
        let (_, body) = site.get(path, None).await;
        assert!(
            body.contains("class=\"experimental\" role=\"note\"")
                && body.contains("very experimental"),
            "{path} has no experimental notice"
        );
    }
}

#[tokio::test]
async fn pages_are_locked_down() {
    let site = start().await;
    let res = site
        .http
        .get(format!("{}/", site.base))
        .send()
        .await
        .unwrap();
    let h = res.headers();
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["cache-control"], "no-store");
    let body = res.text().await.unwrap();
    assert!(body.contains("<html lang=\"en\">"));
    assert!(body.contains("Sign-ups are closed"));

    // Pages that need a login send you to it.
    for path in ["/account", "/admin"] {
        let res = site
            .http
            .get(format!("{}{path}", site.base))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(res.headers()["location"], "/login");
    }
}

#[tokio::test]
async fn sign_up_with_approval() {
    let site = start().await;
    // As the page's script signs up: OPAQUE registration, then the form
    // with the record.
    async fn sign_up(site: &Site, name: &str) -> Result<String, serde_json::Value> {
        let (setup, request) = heimdall_opaque::register_start(PASSWORD).unwrap();
        let (status, answer) = site
            .json(
                "/signup/start",
                None,
                serde_json::json!({
                    "username": name,
                    "note": "Kim's friend",
                    "request": heimdall_proto::to_b64(&request),
                }),
            )
            .await;
        if status != StatusCode::OK {
            return Err(answer);
        }
        let response = heimdall_proto::from_b64(answer["response"].as_str().unwrap()).unwrap();
        let record = heimdall_proto::to_b64(&setup.finish(PASSWORD, &response).unwrap());
        Ok(site
            .post(
                "/signup",
                None,
                &[
                    ("username", name),
                    ("note", "Kim's friend"),
                    ("signup_id", answer["id"].as_str().unwrap()),
                    ("record", &record),
                ],
            )
            .await
            .text()
            .await
            .unwrap())
    }

    // Closed: nothing is created.
    let closed = sign_up(&site, "Bo").await.unwrap_err();
    assert!(
        closed["problem"].as_str().unwrap().contains("closed"),
        "{closed}"
    );
    assert!(site.db.pending_signups().await.unwrap().is_empty());

    site.db.set_signup_mode(SignupMode::Approval).await.unwrap();
    let (_, page) = site.get("/signup", None).await;
    assert!(page.contains("Note to the admins"));
    assert!(
        sign_up(&site, "Bo")
            .await
            .unwrap()
            .contains("waiting for an admin")
    );
    let taken = sign_up(&site, "Bo").await.unwrap_err();
    assert!(
        taken["problem"].as_str().unwrap().contains("taken"),
        "{taken}"
    );
    assert_eq!(taken["field"], "username");
    let pending = site.db.pending_signups().await.unwrap();
    assert_eq!(pending[0].note, "Kim's friend");

    // Cannot log in yet.
    let res = site.try_log_in("Bo", PASSWORD).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.text().await.unwrap().contains("waiting for an admin"));

    // The admin sees the request with its note, and approves it.
    let root = site.log_in("Root").await;
    let (status, page) = site.get("/admin", Some(&root)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.contains("Kim&#39;s friend") || page.contains("Kim's friend"),
        "{page}"
    );
    let res = site
        .post(
            "/admin",
            Some(&root),
            &[("csrf", &root.csrf), ("action", "approve"), ("name", "Bo")],
        )
        .await;
    assert!(res.text().await.unwrap().contains("Approved Bo."));
    site.log_in("bo@example.org").await;
}

#[tokio::test]
async fn admin_page_is_for_admins_and_needs_csrf() {
    let site = start().await;
    let kim = site.log_in("Kim").await;
    let (status, _) = site.get("/admin", Some(&kim)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let res = site
        .post(
            "/admin",
            Some(&kim),
            &[
                ("csrf", &kim.csrf),
                ("action", "set_signups"),
                ("mode", "open"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(site.db.signup_mode().await.unwrap(), SignupMode::Closed);

    let root = site.log_in("Root").await;
    // With nobody waiting it says so, with no empty list; and the header
    // marks this page's own link as the current one.
    let (status, page) = site.get("/admin", Some(&root)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Nobody is waiting."), "{page}");
    assert!(!page.contains("<ul class=\"rows\"></ul>"), "{page}");
    assert!(
        page.contains("<a href=\"/admin\" aria-current=\"page\">"),
        "{page}"
    );
    assert_eq!(page.matches("aria-current").count(), 1, "{page}");
    // Wrong or missing CSRF value: refused.
    for csrf in ["", "guess", &kim.csrf] {
        let res = site
            .post(
                "/admin",
                Some(&root),
                &[("csrf", csrf), ("action", "set_signups"), ("mode", "open")],
            )
            .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "csrf {csrf:?}");
    }
    // From another site: refused even with the right value.
    let res = site
        .http
        .post(format!("{}/admin", site.base))
        .header("cookie", &root.cookie)
        .header("sec-fetch-site", "cross-site")
        .form(&[
            ("csrf", root.csrf.as_str()),
            ("action", "set_signups"),
            ("mode", "open"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(site.db.signup_mode().await.unwrap(), SignupMode::Closed);

    let res = site
        .post(
            "/admin",
            Some(&root),
            &[
                ("csrf", &root.csrf),
                ("action", "set_signups"),
                ("mode", "open"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(site.db.signup_mode().await.unwrap(), SignupMode::Open);
}

#[tokio::test]
async fn login_link_and_qr_code() {
    let site = start().await;
    let kim = site.log_in("Kim").await;
    let res = site
        .post("/account/link", Some(&kim), &[("csrf", &kim.csrf)])
        .await;
    let page = res.text().await.unwrap();
    assert!(
        page.contains("heimdall://login?address=Kim%40example.org&amp;server="),
        "{page}"
    );
    assert!(page.contains("<svg"), "QR code missing");
    assert!(page.contains("aria-label=\"QR code of the login link\""));
}

#[tokio::test]
async fn changing_password_logs_out_everything_else() {
    let site = start().await;
    let first = site.log_in("Kim").await;
    let second = site.log_in("Kim").await;
    async fn change(site: &Site, b: &Browser, current: &str, new: &str) -> reqwest::Response {
        let (login, login_request) = heimdall_opaque::login_start(current).unwrap();
        let (setup, registration) = heimdall_opaque::register_start(new).unwrap();
        let (status, answer) = site
            .json(
                "/account/password/start",
                Some(b),
                serde_json::json!({
                    "csrf": b.csrf,
                    "login": heimdall_proto::to_b64(&login_request),
                    "registration": heimdall_proto::to_b64(&registration),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let b64 = |k: &str| heimdall_proto::from_b64(answer[k].as_str().unwrap()).unwrap();
        let finalization = login
            .finish(current, &b64("login"))
            .unwrap_or_else(|_| vec![0; 64]);
        let record = setup.finish(new, &b64("registration")).unwrap();
        site.post(
            "/account/password",
            Some(b),
            &[
                ("csrf", &b.csrf),
                ("change_id", answer["id"].as_str().unwrap()),
                ("finalization", &heimdall_proto::to_b64(&finalization)),
                ("record", &heimdall_proto::to_b64(&record)),
            ],
        )
        .await
    }
    let wrong = change(&site, &first, "not my password", "a new password").await;
    assert!(wrong.text().await.unwrap().contains("password is wrong"));
    let res = change(&site, &first, PASSWORD, "a new password").await;
    assert!(
        res.headers().contains_key("set-cookie"),
        "a fresh session for this browser"
    );
    assert!(res.text().await.unwrap().contains("Password changed"));
    let (status, _) = site.get("/account", Some(&second)).await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "the other browser is logged out"
    );
    site.db.verify("Kim", "a new password").await.unwrap();
    assert!(site.db.verify("Kim", PASSWORD).await.is_err());
}

#[tokio::test]
async fn logins_are_rate_limited() {
    let site = start().await;
    let mut limited = false;
    for _ in 0..15 {
        let (login, request) = heimdall_opaque::login_start("wrong password").unwrap();
        drop(login);
        let (status, _) = site
            .json(
                "/login/start",
                None,
                serde_json::json!({ "username": "Kim", "request": heimdall_proto::to_b64(&request) }),
            )
            .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited);
}

#[tokio::test]
async fn pages_share_a_layout_and_point_to_field_errors() {
    let site = start().await;

    // The stylesheet comes from the server itself.
    let res = site
        .http
        .get(format!("{}/style.css", site.base))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/css")
    );
    assert!(
        res.text()
            .await
            .unwrap()
            .contains("prefers-color-scheme: dark")
    );

    // Unknown addresses get a page of their own, locked down like the rest,
    // with the header naming the server.
    let res = site
        .http
        .get(format!("{}/nowhere", site.base))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(res.headers().contains_key("content-security-policy"));
    let page = res.text().await.unwrap();
    assert!(page.contains("Page not found"), "{page}");
    assert!(page.contains("href=\"/style.css?v="), "{page}");
    assert!(
        page.contains("<span class=\"domain\">example.org</span>"),
        "{page}"
    );
    assert!(page.contains("href=\"#main\""), "{page}");

    // A problem with one field is said for it, for the page's script to
    // show by the field.
    let (_, request) = heimdall_opaque::login_start("x password").unwrap();
    let (status, answer) = site
        .json(
            "/login/start",
            None,
            serde_json::json!({
                "username": "kim@elsewhere.example.org",
                "request": heimdall_proto::to_b64(&request),
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(answer["field"], "username", "{answer}");
    // A wrong password does not say which field was wrong.
    let page = site
        .try_log_in("Kim", "wrong password")
        .await
        .text()
        .await
        .unwrap();
    assert!(page.contains("role=\"alert\""), "{page}");
    assert!(page.contains("Wrong address or password"), "{page}");
}
