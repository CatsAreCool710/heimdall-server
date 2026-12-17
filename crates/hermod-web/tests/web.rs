//! Drives the web pages over HTTP against a real server.

use hermod_proto::SignupMode;
use hermod_server::db::{Db, NewAccount};
use hermod_server::{Config, serve_with};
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
    db.create_account("Rae", PASSWORD, NewAccount::Active { admin: true }, false)
        .await
        .unwrap();
    db.set_owner("Rae", true).await.unwrap();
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
        let (login, request) = hermod_opaque::login_start(password).unwrap();
        let (status, answer) = self
            .json(
                "/login/start",
                None,
                serde_json::json!({ "username": name, "request": hermod_proto::to_b64(&request) }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let response = hermod_proto::from_b64(answer["response"].as_str().unwrap()).unwrap();
        // A wrong password shows here, in the browser; send something
        // anyway, as a broken page might, to hear the server refuse it.
        let finalization = login
            .finish(password, &response)
            .unwrap_or_else(|_| vec![0; 64]);
        let finalization = hermod_proto::to_b64(&finalization);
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
            "__Host-hermod=",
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

/// Every page says Hermod is experimental, error pages included.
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
        let (setup, request) = hermod_opaque::register_start(PASSWORD).unwrap();
        let (status, answer) = site
            .json(
                "/signup/start",
                None,
                serde_json::json!({
                    "username": name,
                    "note": "Kim's friend",
                    "request": hermod_proto::to_b64(&request),
                }),
            )
            .await;
        if status != StatusCode::OK {
            return Err(answer);
        }
        let response = hermod_proto::from_b64(answer["response"].as_str().unwrap()).unwrap();
        let record = hermod_proto::to_b64(&setup.finish(PASSWORD, &response).unwrap());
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
    assert!(page.contains("Note to the Admins"));
    assert!(
        sign_up(&site, "Bo")
            .await
            .unwrap()
            .contains("waiting for an Admin")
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
    assert!(res.text().await.unwrap().contains("waiting for an Admin"));

    // The admin sees the request with its note, and approves it.
    let root = site.log_in("Rae").await;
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
async fn final_closure_needs_a_review_in_this_browser() {
    let site = start().await;
    let first = site.log_in("Rae").await;
    let second = site.log_in("Rae").await;
    let (_, page) = site.get("/admin", Some(&first)).await;
    assert!(page.contains("Review closing Kim"));
    assert!(!page.contains("Review closing Rae"));
    let review = site
        .post(
            "/admin",
            Some(&first),
            &[
                ("csrf", &first.csrf),
                ("name", "Kim"),
                ("action", "review_closure"),
            ],
        )
        .await
        .text()
        .await
        .unwrap();
    assert!(review.contains("Permanently close Kim?") && review.contains("end for everyone"));
    let operation = field(&review, "operation");
    let subject = field(&review, "subject");
    for (who, csrf, closed) in [
        (&second, second.csrf.as_str(), false),
        (&first, "invalid", false),
        (&first, first.csrf.as_str(), true),
    ] {
        let page = site
            .post(
                "/admin",
                Some(who),
                &[
                    ("csrf", csrf),
                    ("action", "confirm_closure"),
                    ("name", "Kim"),
                    ("operation", &operation),
                    ("subject", &subject),
                ],
            )
            .await
            .text()
            .await
            .unwrap();
        assert_eq!(page.contains("Closed the account Kim."), closed);
        assert_eq!(site.db.find_user("Kim").await.unwrap().is_none(), closed);
    }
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

    let root = site.log_in("Rae").await;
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
        page.contains("hermod://login?address=Kim%40example.org&amp;server="),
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
        let (login, login_request) = hermod_opaque::login_start(current).unwrap();
        let (setup, registration) = hermod_opaque::register_start(new).unwrap();
        let (status, answer) = site
            .json(
                "/account/password/start",
                Some(b),
                serde_json::json!({
                    "csrf": b.csrf,
                    "login": hermod_proto::to_b64(&login_request),
                    "registration": hermod_proto::to_b64(&registration),
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let b64 = |k: &str| hermod_proto::from_b64(answer[k].as_str().unwrap()).unwrap();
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
                ("finalization", &hermod_proto::to_b64(&finalization)),
                ("record", &hermod_proto::to_b64(&record)),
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
        let (login, request) = hermod_opaque::login_start("wrong password").unwrap();
        drop(login);
        let (status, _) = site
            .json(
                "/login/start",
                None,
                serde_json::json!({ "username": "Kim", "request": hermod_proto::to_b64(&request) }),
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
    let (_, request) = hermod_opaque::login_start("x password").unwrap();
    let (status, answer) = site
        .json(
            "/login/start",
            None,
            serde_json::json!({
                "username": "kim@elsewhere.example.org",
                "request": hermod_proto::to_b64(&request),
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

/// A report from Sam about `about`, with a message, a voice message
/// with its recording, and `note`. Returns its id.
async fn report_about(site: &Site, id: &str, about: &str, note: &str) -> String {
    use hermod_proto::{ReportAbout, ReportCategory, ReportedItem, ReportedKind};
    let sam = match site.db.find_user("Sam").await.unwrap() {
        Some(sam) => sam,
        None => site.db.create_user("Sam", PASSWORD).await.unwrap(),
    };
    let room = hermod_proto::valid_room(about).then_some(about);
    let subject = match room {
        Some(room) => ReportAbout::PrivateChannel { room: room.into() },
        None => ReportAbout::Person {
            address: about.into(),
        },
    };
    let about = if room.is_some() {
        "kim@example.org"
    } else {
        about
    };
    let items = [
        ReportedItem {
            seq: None,
            from: about.into(),
            at: 1_765_400_000,
            kind: ReportedKind::Text {
                text: "get lost".into(),
            },
        },
        ReportedItem {
            seq: None,
            from: about.into(),
            at: 1_765_400_060,
            kind: ReportedKind::Voice {
                millis: 8000,
                audio: Some(RECORDING.to_vec()),
                kept_audio: 0,
            },
        },
    ];
    let added = site
        .db
        .add_report(&hermod_server::db::NewReportRow {
            id,
            reporter: Some(sam.id),
            from: "sam@example.org",
            about: &subject,
            category: ReportCategory::Harassment,
            note,
            items: &items,
            room,
            channel: None,
            hub: None,
            forward: false,
            forward_with_name: false,
            forward_note: false,
            forwarded_by: None,
            origin_id: None,
            // Now, as for a report that has just come in. The server
            // resolves one that has been open too long as it starts and
            // every minute after, and a fixed time would long have been
            // too long ago: whether the report was open would depend on
            // how quickly the test got there.
            at: i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            )
            .unwrap(),
        })
        .await
        .unwrap();
    assert!(added);
    id.to_string()
}

/// What stands in for a recording: the pages pass it on untouched.
const RECORDING: &[u8] = b"OggS a recording, as its reporter sent it";

/// What the record of staff actions says was done, oldest first: who,
/// what, and the detail.
async fn record(site: &Site) -> Vec<(String, String, String)> {
    site.db
        .audit_list(0)
        .await
        .unwrap()
        .into_iter()
        .map(|e| (e.admin, e.action, e.detail))
        .collect()
}

/// An account's name may hold `?`, `#`, `/` and `%`. The link to its
/// page and the page's form name that account, and no other: written
/// as they are, `/admin/accounts/a?b` is the page of the account `a`.
#[tokio::test]
async fn an_account_page_is_for_that_account_whatever_is_in_its_name() {
    let site = start().await;
    let names = [
        ("a?b", "/admin/accounts/a%3Fb"),
        ("c#d", "/admin/accounts/c%23d"),
        ("e/f", "/admin/accounts/e%2Ff"),
        ("100%", "/admin/accounts/100%25"),
    ];
    for name in ["a", "c", "e"]
        .into_iter()
        .chain(names.map(|(name, _)| name))
    {
        site.db.create_user(name, PASSWORD).await.unwrap();
    }
    let root = site.log_in("Rae").await;
    let (status, admin) = site.get("/admin", Some(&root)).await;
    assert_eq!(status, StatusCode::OK);
    for (name, path) in names {
        assert!(
            admin.contains(&format!("href=\"{path}\"")),
            "{name}: {admin}"
        );
        let (status, page) = site.get(path, Some(&root)).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert!(
            page.contains(&format!("action=\"{path}\"")),
            "{name}: {page}"
        );
        let res = site
            .post(
                path,
                Some(&root),
                &[
                    ("csrf", &root.csrf),
                    ("action", "warn"),
                    ("text", "Mind the rules."),
                ],
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK, "{name}");
    }
    // Each warning went to the account its page is for.
    let warned: Vec<String> = site
        .db
        .audit_list(0)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.about.to_lowercase())
        .collect();
    let is = |about: &str, name: &str| about == name || about == format!("{name}@example.org");
    for (name, _) in names {
        assert!(warned.iter().any(|t| is(t, name)), "{name}: {warned:?}");
    }
    for name in ["a", "c", "e"] {
        assert!(!warned.iter().any(|t| is(t, name)), "{name}: {warned:?}");
    }
}

#[tokio::test]
async fn the_reports_pages_are_for_staff_and_show_what_a_report_holds() {
    let site = start().await;
    site.db.create_user("Moe", PASSWORD).await.unwrap();
    site.db.set_moderator("Moe", true).await.unwrap();
    let id = report_about(
        &site,
        "019b0f5e-7c3a-7abc-8def-0123456789ab",
        "kim@example.org",
        "<script>alert(1)</script> a note",
    )
    .await;
    let one = format!("/admin/reports/{id}");
    let recording = format!("{one}/recording/2");

    // Nobody but the staff: not someone who is not logged in, and not
    // an account without a role, whatever it asks for.
    for path in [
        "/admin/reports",
        one.as_str(),
        recording.as_str(),
        "/admin/accounts/Kim",
    ] {
        let res = site
            .http
            .get(format!("{}{path}", site.base))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(res.headers()["location"], "/login");
    }
    let kim = site.log_in("Kim").await;
    for path in [
        "/admin/reports",
        one.as_str(),
        recording.as_str(),
        "/admin/accounts/Kim",
    ] {
        let (status, page) = site.get(path, Some(&kim)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            !page.contains("get lost") && !page.contains("OggS"),
            "{page}"
        );
    }
    for (path, action) in [(one.as_str(), "delete"), ("/admin/accounts/Rae", "warn")] {
        let res = site
            .post(
                path,
                Some(&kim),
                &[
                    ("csrf", &kim.csrf),
                    ("action", action),
                    ("sure", "yes"),
                    ("text", "hello"),
                ],
            )
            .await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert!(site.db.report(&id).await.unwrap().is_some());
    assert!(record(&site).await.is_empty());

    // A moderator sees the list, and the header offers it.
    let moderator = site.log_in("Moe").await;
    let (status, page) = site.get("/admin/reports", Some(&moderator)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.contains("<a href=\"/admin/reports\" aria-current=\"page\">Reports</a>"),
        "{page}"
    );
    // Moderators do not get the page that decides who has an account.
    assert!(!page.contains("href=\"/admin\""), "{page}");
    assert!(page.contains("1 open report."), "{page}");
    assert!(
        page.contains("kim@example.org") && !page.contains("sam@example.org"),
        "{page}"
    );
    assert!(
        page.contains(&format!("<a href=\"{one}\">Report {id}, ")),
        "{page}"
    );
    // The summary gives the category and consent. Evidence requires a read.
    assert!(
        page.contains("Harassment or threats, open. No permission to pass it on."),
        "{page}"
    );
    assert!(
        !page.contains("2 items") && !page.contains("with a note"),
        "{page}"
    );
    assert!(
        !page.contains("get lost") && !page.contains("alert(1)"),
        "{page}"
    );
    // Listing reads no report.
    assert!(record(&site).await.is_empty());

    // The report: what its reporter chose, as text, and where the
    // recording is. What they wrote is shown, never run.
    let (status, page) = site.get(&one, Some(&moderator)).await;
    assert_eq!(status, StatusCode::OK);
    for part in [
        "From: sam@example.org",
        "About: kim@example.org",
        "What happened: Harassment or threats",
        "get lost",
        "a voice message, 8 seconds, with a recording of 1 kilobyte",
        "Note: &lt;script&gt;alert(1)&lt;/script&gt; a note",
        "It is not proof of what was said.",
        "Download the recording of item 2, 1 kilobyte",
        "Only Admins and Owners can suspend an account.",
    ] {
        assert!(page.contains(part), "{part}: {page}");
    }
    assert!(!page.contains("<script"), "{page}");
    assert!(!page.contains("OggS"), "{page}");
    assert!(
        page.contains(&format!("<a href=\"{recording}\" download>")),
        "{page}"
    );
    assert_eq!(
        record(&site).await,
        [(
            "Moe@example.org".to_string(),
            "read a report about".to_string(),
            String::new()
        )]
    );

    // The recording, as it was sent, to save: never played or shown in
    // the page. Taking it is on the record.
    let res = site
        .http
        .get(format!("{}{recording}", site.base))
        .header("cookie", &moderator.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "audio/ogg");
    assert_eq!(
        res.headers()["content-disposition"],
        format!("attachment; filename=\"report-{id}-item-2.ogg\"").as_str()
    );
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert_eq!(res.bytes().await.unwrap().as_ref(), RECORDING);
    assert_eq!(
        record(&site).await.last().unwrap(),
        &(
            "Moe@example.org".to_string(),
            "downloaded a recording of a report about".to_string(),
            "item 2".to_string()
        )
    );
    // An item without one, an item that is not there, a report that is
    // not there: nothing, and nothing on the record.
    let before = record(&site).await.len();
    for path in [
        format!("{one}/recording/1"),
        format!("{one}/recording/0"),
        format!("{one}/recording/3"),
        format!("{one}/recording/-1"),
        format!("{one}/recording/x"),
        "/admin/reports/nothing/recording/2".to_string(),
        "/admin/reports/nothing".to_string(),
        "/admin/reports/%3Cscript%3Ealert(2)%3C%2Fscript%3E".to_string(),
        format!("/admin/reports/{}", "a".repeat(400)),
        "/admin/accounts/nobody".to_string(),
    ] {
        let (status, page) = site.get(&path, Some(&moderator)).await;
        assert!(
            status == StatusCode::NOT_FOUND || status == StatusCode::BAD_REQUEST,
            "{path}: {status}"
        );
        assert!(!page.contains("alert(2)"), "{page}");
    }
    assert_eq!(record(&site).await.len(), before);
}

/// A suspended account has no web pages: the session it had stops
/// counting, and it cannot lift its own suspension from the staff's
/// pages. Nobody lifts the suspension of someone at their own level.
#[tokio::test]
async fn a_suspended_staff_member_has_no_web_session() {
    let site = start().await;
    for name in ["Ada", "Bo"] {
        site.db.create_user(name, PASSWORD).await.unwrap();
        site.db.set_admin(name, true).await.unwrap();
    }
    let ada = site.log_in("Ada").await;
    let bo = site.log_in("Bo").await;
    let (status, _) = site.get("/admin/accounts/ada", Some(&ada)).await;
    assert_eq!(status, StatusCode::OK);

    let until = hermod_server::history::now() + 3600;
    assert!(
        site.db
            .suspend(
                hermod_server::db::RestrictionBy::operator(&Config {
                    domain: "example.org".into(),
                    ..Default::default()
                }),
                "Ada",
                until,
                "Cool off."
            )
            .await
            .unwrap()
    );
    let suspended = || async {
        site.db
            .find_user("Ada")
            .await
            .unwrap()
            .unwrap()
            .suspended_until
    };

    // The session Ada had is no session now: the form to let herself
    // log in again changes nothing, and no page opens.
    let res = site
        .post(
            "/admin/accounts/ada",
            Some(&ada),
            &[("csrf", &ada.csrf), ("action", "unsuspend")],
        )
        .await;
    assert_ne!(res.status(), StatusCode::OK);
    assert_eq!(suspended().await, until);
    let (status, page) = site.get("/admin/accounts/ada", Some(&ada)).await;
    assert_ne!(status, StatusCode::OK, "{page}");
    // A new password login is refused and says until when.
    let res = site.try_log_in("Ada", PASSWORD).await;
    assert_ne!(res.status(), StatusCode::SEE_OTHER);
    assert!(res.text().await.unwrap().contains("suspended until"));

    // Bo is an admin as Ada is, and does not lift it. The owner does.
    let res = site
        .post(
            "/admin/accounts/ada",
            Some(&bo),
            &[("csrf", &bo.csrf), ("action", "unsuspend")],
        )
        .await;
    let page = res.text().await.unwrap();
    assert!(page.contains("at your level or above"), "{page}");
    assert_eq!(suspended().await, until);
    let root = site.log_in("Rae").await;
    let res = site
        .post(
            "/admin/accounts/ada",
            Some(&root),
            &[("csrf", &root.csrf), ("action", "unsuspend")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(suspended().await, 0);
    // Her old session counts again: it was never deleted.
    let (status, _) = site.get("/admin/accounts/ada", Some(&ada)).await;
    assert_eq!(status, StatusCode::OK);
}

/// A report about a member of the staff is not on the pages they see,
/// and they cannot act on it from there. Another member of the staff
/// above them sees it and handles it.
#[tokio::test]
async fn a_report_about_a_staff_member_is_not_on_their_pages() {
    let site = start().await;
    site.db.create_user("Moe", PASSWORD).await.unwrap();
    site.db.set_moderator("Moe", true).await.unwrap();
    let id = report_about(
        &site,
        "019b0f5e-7c3a-7abc-8def-0123456789ac",
        "MOE@example.org",
        "",
    )
    .await;
    let one = format!("/admin/reports/{id}");
    let moderator = site.log_in("Moe").await;
    let root = site.log_in("Rae").await;
    // The list has no report for the Moderator, and the report's own
    // page and its recordings are answered as for a report that does
    // not exist.
    let (status, page) = site.get("/admin/reports", Some(&moderator)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("0 open reports"), "{page}");
    assert!(!page.contains(&id), "{page}");
    for path in [one.clone(), format!("{one}/recording/1")] {
        let (status, page) = site.get(&path, Some(&moderator)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(page.contains("No such report"), "{page}");
    }
    for form in [
        vec![("action", "resolve"), ("outcome", "false")],
        vec![("action", "delete"), ("sure", "yes")],
    ] {
        let mut all = vec![("csrf", moderator.csrf.as_str())];
        all.extend(form);
        let res = site.post(&one, Some(&moderator), &all).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
    let kept = site.db.report(&id).await.unwrap().unwrap();
    assert_eq!(kept.report.state, hermod_proto::ReportState::Open);
    // Nothing of it is written to the record in the Moderator's name.
    assert!(
        site.db
            .audit_list(0)
            .await
            .unwrap()
            .iter()
            .all(|e| e.admin != "Moe@example.org")
    );

    // An Owner sees it and resolves it.
    let (_, page) = site.get("/admin/reports", Some(&root)).await;
    assert!(page.contains("1 open report"), "{page}");
    let (status, _) = site.get(&one, Some(&root)).await;
    assert_eq!(status, StatusCode::OK);
    let res = site
        .post(
            &one,
            Some(&root),
            &[
                ("csrf", root.csrf.as_str()),
                ("action", "resolve"),
                ("outcome", "false"),
            ],
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let kept = site.db.report(&id).await.unwrap().unwrap();
    assert_eq!(kept.report.state, hermod_proto::ReportState::Resolved);
    // The Moderator's own account page says what the staff did about
    // the account, and nothing about the report: not that there was
    // one, nor who handled it. The Owner's view of that page has it.
    let (status, own) = site.get("/admin/accounts/Moe", Some(&moderator)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!own.contains(&id) && !own.contains("(report"), "{own}");
    let (_, theirs) = site.get("/admin/accounts/Moe", Some(&root)).await;
    assert!(theirs.contains(&id), "{theirs}");
}

#[tokio::test]
async fn staff_act_on_a_report_and_an_account_from_the_web_pages() {
    let site = start().await;
    site.db.create_user("Moe", PASSWORD).await.unwrap();
    site.db.set_moderator("Moe", true).await.unwrap();
    let id = report_about(
        &site,
        "019b0f5e-7c3a-7abc-8def-0123456789ab",
        "kim@example.org",
        "",
    )
    .await;
    let one = format!("/admin/reports/{id}");
    let moderator = site.log_in("Moe").await;
    let root = site.log_in("Rae").await;
    let kim_id = site.db.find_user("Kim").await.unwrap().unwrap().id;
    let post = |who: &'static str, path: String, form: Vec<(&'static str, String)>| {
        let site = &site;
        let browser = if who == "Moe" { &moderator } else { &root };
        async move {
            let mut all: Vec<(&str, &str)> = vec![("csrf", &browser.csrf)];
            all.extend(form.iter().map(|(k, v)| (*k, v.as_str())));
            let res = site.post(&path, Some(browser), &all).await;
            (res.status(), res.text().await.unwrap())
        }
    };
    let form = |pairs: &[(&'static str, &str)]| -> Vec<(&'static str, String)> {
        pairs.iter().map(|(k, v)| (*k, v.to_string())).collect()
    };

    // Without the page's own value, or from another site: refused.
    let res = site
        .post(
            &one,
            Some(&moderator),
            &[("csrf", "guess"), ("action", "delete"), ("sure", "yes")],
        )
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = site
        .http
        .post(format!("{}{one}", site.base))
        .header("cookie", &moderator.cookie)
        .header("sec-fetch-site", "cross-site")
        .form(&[
            ("csrf", moderator.csrf.as_str()),
            ("action", "delete"),
            ("sure", "yes"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(site.db.report(&id).await.unwrap().is_some());

    // A moderator warns the account the report is about. The warning
    // waits for Kim, and the record names the report.
    let (status, page) = post(
        "Moe",
        one.clone(),
        form(&[("action", "warn"), ("text", "Stop that.")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("role=\"status\""), "{page}");
    let waiting = site.db.waiting_warnings(Some(kim_id)).await.unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].text, "Stop that.");
    let entry = site.db.audit_list(0).await.unwrap().pop().unwrap();
    assert_eq!(
        (entry.admin.as_str(), entry.report.as_deref()),
        ("Moe@example.org", Some(id.as_str()))
    );
    // An empty warning is none.
    let (_, page) = post(
        "Moe",
        one.clone(),
        form(&[("action", "warn"), ("text", " ")]),
    )
    .await;
    assert!(page.contains("role=\"alert\""), "{page}");
    assert_eq!(
        site.db.waiting_warnings(Some(kim_id)).await.unwrap().len(),
        1
    );

    // Suspending is not a moderator's to do: the server says so, as it
    // does in the apps, whatever form is sent.
    let (_, page) = post(
        "Moe",
        one.clone(),
        form(&[("action", "suspend"), ("amount", "2"), ("unit", "hours")]),
    )
    .await;
    assert!(
        page.contains("Only server Admins and Owners can do that."),
        "{page}"
    );
    let suspended = || async {
        site.db
            .find_user("Kim")
            .await
            .unwrap()
            .unwrap()
            .suspended_until
    };
    assert_eq!(suspended().await, 0);
    // Nor is acting on someone above them, or on themselves.
    for name in ["Rae", "Moe"] {
        let (_, page) = post(
            "Moe",
            format!("/admin/accounts/{name}"),
            form(&[("action", "warn"), ("text", "hello")]),
        )
        .await;
        assert!(page.contains("role=\"alert\""), "{name}: {page}");
    }
    assert!(site.db.waiting_warnings(None).await.unwrap().len() == 1);

    // An owner suspends, for a time that is a number within the limits.
    for (amount, unit) in [
        ("0", "hours"),
        ("many", "hours"),
        ("2", "years"),
        ("99999", "days"),
    ] {
        let (_, page) = post(
            "Rae",
            one.clone(),
            form(&[("action", "suspend"), ("amount", amount), ("unit", unit)]),
        )
        .await;
        assert!(page.contains("role=\"alert\""), "{amount} {unit}: {page}");
        assert_eq!(suspended().await, 0, "{amount} {unit}");
    }
    let (_, page) = post(
        "Rae",
        one.clone(),
        form(&[
            ("action", "suspend"),
            ("amount", "2"),
            ("unit", "hours"),
            ("text", "Cool off."),
        ]),
    )
    .await;
    assert!(page.contains("role=\"status\""), "{page}");
    let now = hermod_server::history::now();
    let until = suspended().await;
    assert!((now + 7100..=now + 7300).contains(&until), "{until}");

    // The account's own page says how it stands and what was done, and
    // acts the same way.
    let (status, page) = site.get("/admin/accounts/kim", Some(&moderator)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("It is suspended until "), "{page}");
    assert!(
        page.contains("It is not kept out of public channels."),
        "{page}"
    );
    assert!(page.contains("Moe@example.org"), "{page}");
    let (_, page) = post(
        "Moe",
        "/admin/accounts/Kim".into(),
        form(&[("action", "restrict"), ("text", "spam in Lobby")]),
    )
    .await;
    assert!(
        page.contains("It is kept out of public channels."),
        "{page}"
    );
    assert!(site.db.is_restricted(kim_id).await.unwrap());
    let (_, page) = post(
        "Rae",
        "/admin/accounts/Kim".into(),
        form(&[("action", "unsuspend")]),
    )
    .await;
    assert!(page.contains("It is not suspended."), "{page}");
    let (_, page) = post(
        "Moe",
        "/admin/accounts/Kim".into(),
        form(&[("action", "unrestrict")]),
    )
    .await;
    assert!(
        page.contains("It is not kept out of public channels."),
        "{page}"
    );
    // The admin page's list of accounts leads there.
    let (_, page) = site.get("/admin", Some(&root)).await;
    assert!(
        page.contains("<a href=\"/admin/accounts/Kim\">Warn, suspend or restrict Kim</a>"),
        "{page}"
    );

    // Resolving needs an outcome the form offers. Once resolved, the
    // page no longer offers it.
    let (_, page) = post(
        "Moe",
        one.clone(),
        form(&[("action", "resolve"), ("outcome", "maybe")]),
    )
    .await;
    assert!(page.contains("Choose what came of it."), "{page}");
    let (_, page) = post(
        "Moe",
        one.clone(),
        form(&[("action", "resolve"), ("outcome", "acted")]),
    )
    .await;
    assert!(page.contains("role=\"status\""), "{page}");
    assert!(!page.contains("Resolve the report"), "{page}");
    let kept = site.db.report(&id).await.unwrap().unwrap();
    assert_eq!(kept.report.state, hermod_proto::ReportState::Resolved);
    assert_eq!(kept.resolved_by.as_deref(), Some("Moe@example.org"));
    // It is no longer among the open ones, and is with all of them.
    let (_, page) = site.get("/admin/reports", Some(&moderator)).await;
    assert!(page.contains("0 open reports."), "{page}");
    assert!(!page.contains(&one), "{page}");
    let (_, page) = site.get("/admin/reports?all=1", Some(&moderator)).await;
    assert!(page.contains(&one), "{page}");

    // The reporter did not allow passing it on, and it concerns no
    // other server: not offered, and refused if asked anyway.
    assert!(!page.contains("Pass the report on"), "{page}");
    let (_, page) = post("Moe", one.clone(), form(&[("action", "forward")])).await;
    assert!(page.contains("role=\"alert\""), "{page}");
    // An action no form has does nothing.
    let (_, page) = post("Moe", one.clone(), form(&[("action", "purge")])).await;
    assert!(page.contains("Something went wrong."), "{page}");

    // Deleting asks for the box to be ticked, then leaves nothing.
    let (_, page) = post("Moe", one.clone(), form(&[("action", "delete")])).await;
    assert!(
        page.contains("Tick the box to delete the report."),
        "{page}"
    );
    assert!(site.db.report(&id).await.unwrap().is_some());
    let (status, page) = post(
        "Moe",
        one.clone(),
        form(&[("action", "delete"), ("sure", "yes")]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains(&format!("Report {id} is deleted.")), "{page}");
    assert!(site.db.report(&id).await.unwrap().is_none());
    let (status, _) = site.get(&one, Some(&moderator)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post("Moe", one, form(&[("action", "delete"), ("sure", "yes")])).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn private_report_html_never_has_a_routing_id_or_an_unverified_action() {
    let site = start().await;
    site.db.create_user("Moe", PASSWORD).await.unwrap();
    site.db.set_moderator("Moe", true).await.unwrap();
    let room = "x".repeat(43);
    let id = report_about(
        &site,
        "019b0f5e-7c3a-7abc-8def-0123456789ab",
        &room,
        "Check this.",
    )
    .await;
    let who = site.log_in("Moe").await;
    for path in ["/admin/reports".to_owned(), format!("/admin/reports/{id}")] {
        let (status, page) = site.get(&path, Some(&who)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("an invite-only channel"));
        assert!(!page.contains(&room));
        assert!(
            !page.contains("channel-suspend")
                && !page.contains("channel-delete")
                && !page.contains("channel-lift")
        );
    }
    assert!(!format!("{:?}", site.db.audit_list(0).await.unwrap()).contains(&room));
}
