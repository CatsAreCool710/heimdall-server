//! The server's web pages: sign up, log in, an account page that hands a
//! one-time login link (and QR code) to the app, and the admin page.
//!
//! Plain HTML forms, so they work with any browser and screen reader.
//! Three pages run a script: log in, sign up and the password page, which
//! check passwords with OPAQUE in the browser (see [`crate::password`]) and
//! use passkeys. Without JavaScript they say so and offer logging in with
//! the app instead. Security:
//! - Sessions are random 256-bit tokens, stored hashed, in a
//!   `__Host-` cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`.
//! - Every form a logged-in user sends carries a per-session CSRF value,
//!   compared in constant time, and every POST must come from this site
//!   (`Sec-Fetch-Site`, else `Origin`).
//! - A strict Content-Security-Policy (no scripts at all, except this
//!   site's own on those three pages, checked by Subresource Integrity), no
//!   framing, no referrer (login links carry a token), and nothing is
//!   cached.
//! - Log-in and sign-up attempts are rate limited per client address.
//! - The server never sees a password: it keeps an OPAQUE record of it.
//!   Changing yours logs out every other session and device.

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{ConnectInfo, Form, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use hermod_proto::{AdminRequest, SignupMode};
use maud::{DOCTYPE, Markup, PreEscaped, html};
use serde::Deserialize;

use hermod_server::LoginStep;
use hermod_server::accounts;
use hermod_server::db::{AuthError, TokenKind, TokenUse};
use hermod_server::web_api::{describe_signups, websocket_url};
use hermod_server::{AppState, SERVER_NAME};

use crate::{passkeys, password, reports, security};

pub(crate) use hermod_server::accounts::capitalize;

const COOKIE: &str = "__Host-hermod";

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(home))
        .route("/style.css", get(style))
        .route("/assets/opaque.js", get(password::glue))
        .route("/assets/opaque_bg.wasm", get(password::wasm))
        .route("/assets/password.js", get(password::page_script))
        .route("/signup", get(signup_page).post(signup))
        .route("/signup/start", post(password::signup_start))
        .route("/login", get(login_page).post(login))
        .route("/login/start", post(password::login_start))
        .route("/login/code", post(security::login_code))
        .route("/login/passkey/start", post(passkeys::login_start))
        .route("/login/passkey/finish", post(passkeys::login_finish))
        .route(
            "/login/app",
            get(security::app_login_page).post(security::app_login_start),
        )
        .route("/login/app/continue", post(security::app_login_continue))
        .route("/logout", post(logout))
        .route("/account", get(account))
        .route("/account/link", post(make_link))
        .route(
            "/account/password",
            get(password_page).post(change_password),
        )
        .route("/account/password/start", post(password::change_start))
        .route("/account/passkeys/start", post(passkeys::add_start))
        .route("/account/passkeys/finish", post(passkeys::add_finish))
        .route("/account/passkeys/remove", post(security::remove_passkey))
        .route("/account/totp", post(security::totp))
        .route("/account/devices", post(forget_device))
        .route(
            "/device",
            get(security::device_page).post(security::device_decide),
        )
        .route("/admin", get(admin_page).post(admin_action))
        .route("/admin/reports", get(reports::list))
        .route("/admin/reports/{id}", get(reports::show).post(reports::act))
        .route(
            "/admin/reports/{id}/recording/{item}",
            get(reports::recording),
        )
        .route(
            "/admin/accounts/{name}",
            get(reports::account).post(reports::account_act),
        )
        .fallback(not_found)
        .layer(middleware::from_fn(security_headers))
}

pub(crate) async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    let set = |h: &mut HeaderMap, name: header::HeaderName, value: &'static str| {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    };
    set(
        h,
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(h, header::REFERRER_POLICY, "no-referrer");
    set(
        h,
        header::STRICT_TRANSPORT_SECURITY,
        "max-age=31536000; includeSubDomains",
    );
    set(h, header::CACHE_CONTROL, "no-store");
    set(
        h,
        header::HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    );
    response
}

async fn style() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        STYLE,
    )
        .into_response()
}

/// The pages' one stylesheet, served from `/style.css`.
const STYLE: &str = include_str!("style.css");

/// Its address, with the version so a new release is not styled by an old
/// cached copy.
const STYLE_URL: &str = concat!("/style.css?v=", env!("CARGO_PKG_VERSION"));

tokio::task_local! {
    /// The server's domain while a request is handled, for the page header.
    static DOMAIN: String;
    /// The path of the page being handled, so the header's link to it can
    /// say it is the current page.
    static PATH: String;
}

/// Makes the server's domain and the request's path known to [`page`] for
/// the whole request, so every page, error pages included, can show the
/// domain in its header and mark its own link there.
pub(crate) async fn with_domain(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    DOMAIN
        .scope(
            state.config().domain.clone(),
            PATH.scope(path, next.run(request)),
        )
        .await
}

/// A link in the site header: marked as the current page (for screen
/// readers, and underlined) when it is the one being shown.
fn nav_link(href: &str, label: &str) -> Markup {
    let current = PATH.try_with(|p| p == href).unwrap_or(false);
    html! { li { a href=(href) aria-current=[current.then_some("page")] { (label) } } }
}

/// The page for addresses that have none.
pub(crate) async fn not_found() -> Response {
    status_page(
        StatusCode::NOT_FOUND,
        "Page not found",
        "There is no page at this address. Check it for typing mistakes, or start again from the home page.",
    )
}

// --- page parts -----------------------------------------------------------

/// A message at the top of a page after a form was sent.
pub(crate) enum Flash {
    None,
    Ok(String),
    /// A problem with the form as a whole.
    Problem(String),
    /// A problem with one field, by its id: shown at the top and by the
    /// field, which points to it with `aria-describedby`.
    Field(&'static str, String),
}

impl Flash {
    /// The problem with field `id`, if there is one.
    fn problem_with(&self, id: &str) -> Option<&str> {
        match self {
            Flash::Field(field, text) if *field == id => Some(text),
            _ => None,
        }
    }
}

/// A round icon beside a message, so it is not told by color alone.
/// Hidden from screen readers: the message's own words say the same.
pub(crate) fn icon(symbol: &str) -> Markup {
    html! { span class="icon" aria-hidden="true" { span { (symbol) } } }
}

pub(crate) fn flash(f: &Flash) -> Markup {
    html! {
        @match f {
            Flash::None => {},
            Flash::Ok(text) => p role="status" class="notice done" { (icon("✓")) span { (text) } },
            Flash::Problem(text) | Flash::Field(_, text) => {
                p role="alert" class="notice problem" { (icon("!")) span { (text) } }
            }
        }
    }
}

/// A labeled form field: label, then any hint and error, then the control
/// itself. `control` gets the `aria-describedby` value (hint and error ids)
/// and the `aria-invalid` value, to put on the input.
pub(crate) fn field(
    f: &Flash,
    id: &str,
    label: &str,
    hint: Option<Markup>,
    control: impl FnOnce(Option<String>, Option<&'static str>) -> Markup,
) -> Markup {
    let problem = f.problem_with(id);
    let hint_id = format!("{id}-hint");
    let error_id = format!("{id}-error");
    let described: Vec<&str> = [
        hint.as_ref().map(|_| hint_id.as_str()),
        problem.map(|_| error_id.as_str()),
    ]
    .into_iter()
    .flatten()
    .collect();
    let described = (!described.is_empty()).then(|| described.join(" "));
    html! {
        div class="field" {
            label for=(id) { (label) }
            @if let Some(hint) = hint {
                p class="hint" id=(hint_id) { (hint) }
            }
            @if let Some(problem) = problem {
                p class="field-error" id=(error_id) { (icon("!")) span { "Error: " (problem) } }
            }
            (control(described, problem.map(|_| "true")))
        }
    }
}

pub(crate) fn page(title: &str, session: Option<&TokenUse>, body: Markup) -> Markup {
    let domain = DOMAIN.try_with(String::clone).ok();
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="referrer" content="no-referrer";
                meta name="color-scheme" content="light dark";
                title { (title) " - Hermod" }
                link rel="stylesheet" href=(STYLE_URL);
            }
            body {
                a class="skip" href="#main" { "Skip to content" }
                header class="site-header" {
                    div class="bar" {
                        p class="brand" {
                            span class="name" { "Hermod" }
                            @if let Some(domain) = &domain {
                                " "
                                span class="domain" { (domain) }
                            }
                        }
                        nav aria-label="Site" {
                            ul {
                                (nav_link("/", "Home"))
                                @if let Some(s) = session {
                                    (nav_link("/account", "Your account"))
                                    @if s.account.is_admin() {
                                        (nav_link("/admin", "Admin"))
                                    }
                                    // Moderators too: the reports are
                                    // for all of the server's staff.
                                    @if s.account.role.is_some() {
                                        (nav_link("/admin/reports", "Reports"))
                                    }
                                } @else {
                                    (nav_link("/login", "Log in"))
                                    (nav_link("/signup", "Sign up"))
                                }
                            }
                        }
                    }
                }
                // On every page, so nobody takes it for a finished service.
                div class="experimental" role="note" {
                    p {
                        strong { "Experimental." }
                        " Hermod is new and very experimental. Expect bugs and breaking changes, and do not rely on it for anything that matters yet."
                    }
                }
                main id="main" tabindex="-1" {
                    h1 { (title) }
                    (body)
                }
            }
        }
    }
}

pub(crate) fn csrf_field(session: &TokenUse) -> Markup {
    html! { input type="hidden" name="csrf" value=(session.csrf); }
}

pub(crate) fn status_page(status: StatusCode, title: &str, text: &str) -> Response {
    (
        status,
        page(
            title,
            None,
            html! {
                p role="alert" class="notice problem" { (icon("!")) span { (text) } }
                p { a href="/" { "Go to the home page" } }
            },
        ),
    )
        .into_response()
}

pub(crate) fn slow_down() -> Response {
    status_page(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many tries",
        "Too many tries from your address. Wait a minute and try again.",
    )
}

pub(crate) fn forbidden() -> Response {
    status_page(
        StatusCode::FORBIDDEN,
        "Request refused",
        "This form did not come from this site, or the page was too old. Go back, reload the page and try again.",
    )
}

pub(crate) use hermod_server::accounts::when;

// --- request checks -------------------------------------------------------

/// Whether a POST came from a page on this site. Browsers send
/// `Sec-Fetch-Site`; older ones at least `Origin`. Requests with neither
/// are not from a browser, so there is no cross-site forgery to stop.
pub(crate) fn same_site(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        return matches!(site, "same-origin" | "none");
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    origin == format!("https://{host}") || origin == format!("http://{host}")
}

pub(crate) async fn session(state: &AppState, jar: &CookieJar) -> Option<TokenUse> {
    let token = jar.get(COOKIE)?.value().to_string();
    match state.db().use_token(&token, TokenKind::Web).await {
        Ok(found) => found,
        Err(e) => {
            tracing::error!("reading a web session: {e:#}");
            None
        }
    }
}

pub(crate) fn csrf_ok(session: &TokenUse, given: &str) -> bool {
    use subtle::ConstantTimeEq;
    !session.csrf.is_empty() && bool::from(session.csrf.as_bytes().ct_eq(given.as_bytes()))
}

/// A logged-in POST: from this site, with a session and the right CSRF value.
pub(crate) async fn checked(
    state: &AppState,
    jar: &CookieJar,
    headers: &HeaderMap,
    csrf: &str,
) -> Result<TokenUse, Response> {
    if !same_site(headers) {
        return Err(forbidden());
    }
    match session(state, jar).await {
        Some(s) if csrf_ok(&s, csrf) => Ok(s),
        Some(_) => Err(forbidden()),
        None => Err(Redirect::to("/login").into_response()),
    }
}

pub(crate) fn session_cookie(token: String) -> Cookie<'static> {
    host_cookie(COOKIE, token)
}

/// A `__Host-` cookie for this site only, kept from scripts and other
/// sites. No expiry: the browser drops it when closed, and the server
/// ends what it holds in its own time.
pub(crate) fn host_cookie(name: &'static str, value: String) -> Cookie<'static> {
    Cookie::build((name, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        .build()
}

pub(crate) fn internal(e: anyhow::Error) -> Response {
    tracing::error!("web page: {e:#}");
    status_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Server error",
        "Something went wrong on the server. Try again later.",
    )
}

// --- home -----------------------------------------------------------------

async fn home(State(state): State<AppState>, jar: CookieJar) -> Response {
    let s = session(&state, &jar).await;
    let mode = state.db().signup_mode().await.unwrap_or_default();
    let domain = &state.config().domain;
    page(
        &format!("Hermod for {domain}"),
        s.as_ref(),
        html! {
            p class="lead" { "This is the push-to-talk server for " strong { (domain) } ". People here have addresses like kim@" (domain) "." }
            div class="card" {
                @if let Some(s) = &s {
                    p { "You are logged in as " strong { (s.account.username) "@" (domain) } ". " a href="/account" { "Go to your account" } "." }
                } @else {
                    p { a href="/login" { "Log in" } " to open the app from here or manage your devices." }
                    @match mode {
                        SignupMode::Closed => p { "Sign-ups are closed. Ask an Admin of this server for an account or an invite." },
                        SignupMode::Approval => p { a href="/signup" { "Ask for an account" } ". An Admin approves each request." },
                        SignupMode::Open => p { a href="/signup" { "Sign up" } " for an account." },
                    }
                }
            }
            p class="hint small" { (SERVER_NAME) }
        },
    )
    .into_response()
}

// --- sign up --------------------------------------------------------------

#[derive(Deserialize)]
struct SignupForm {
    username: String,
    #[serde(default)]
    note: String,
    /// Set by the page's script: the OPAQUE sign-up under way, and the
    /// record of the password. Without the script there is a password
    /// instead, which is not used.
    #[serde(default)]
    signup_id: String,
    #[serde(default)]
    record: String,
}

fn signup_form(state: &AppState, mode: SignupMode, name: &str, note: &str, f: Flash) -> Response {
    let domain = &state.config().domain;
    let title = if mode == SignupMode::Approval {
        "Ask for an account"
    } else {
        "Sign up"
    };
    password::with_scripts(page(
        title,
        None,
        html! {
            (flash(&f))
            @if mode == SignupMode::Closed {
                p { "Sign-ups are closed. Ask an Admin of this server for an account or an invite." }
            } @else {
                (password::needs_script("Signing up here", html! { "Ask someone with the Hermod app for an invite, or sign up in the app." }))
                (password::script_problem())
                @if mode == SignupMode::Approval {
                    p { "An Admin reads each request. You can log in once they approve yours." }
                }
                form class="card" method="post" action="/signup" data-opaque="signup" {
                    input type="hidden" name="signup_id" value="";
                    input type="hidden" name="record" value="";
                    (field(&f, "username", "Username",
                        Some(html! { "Your address will be USERNAME@" (domain) ". Letters and digits of any language and the usual punctuation, with no spaces and no @." }),
                        |described, invalid| html! {
                            input type="text" id="username" name="username" value=(name) required
                                autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32"
                                aria-describedby=[described] aria-invalid=[invalid];
                        }))
                    (field(&f, "password", "Password",
                        Some(html! { "At least 8 characters. Use a long phrase or a password manager. Your password never leaves this browser." }),
                        |described, invalid| html! {
                            input type="password" id="password" name="password" required minlength="8" maxlength="256"
                                autocomplete="new-password" aria-describedby=[described] aria-invalid=[invalid];
                        }))
                    (field(&f, "confirm", "Confirm password", None, |described, invalid| html! {
                        input type="password" id="confirm" name="confirm" required autocomplete="new-password"
                            aria-describedby=[described] aria-invalid=[invalid];
                    }))
                    @if mode == SignupMode::Approval {
                        (field(&f, "note", "Note to the Admins (optional)",
                            Some(html! { "Who you are, or who invited you." }),
                            |described, invalid| html! {
                                textarea id="note" name="note" rows="3" maxlength="500"
                                    aria-describedby=[described] aria-invalid=[invalid] { (note) }
                            }))
                    }
                    div class="actions" {
                        button type="submit" class="primary" { (title) }
                    }
                }
                p { "Already have an account? " a href="/login" { "Log in" } "." }
                (password::scripts())
            }
        },
    ))
}

async fn signup_page(State(state): State<AppState>) -> Response {
    let mode = state.db().signup_mode().await.unwrap_or_default();
    signup_form(&state, mode, "", "", Flash::None)
}

async fn signup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<SignupForm>,
) -> Response {
    if !same_site(&headers) {
        return forbidden();
    }
    let addr = state.client_addr(peer, &headers);
    let mode = match state.db().signup_mode().await {
        Ok(mode) => mode,
        Err(e) => return internal(e),
    };
    let again = |f: Flash| signup_form(&state, mode, &form.username, &form.note, f);
    if mode == SignupMode::Closed {
        return signup_form(&state, mode, "", "", Flash::None);
    }
    let record = hermod_proto::from_b64(&form.record).filter(|r| !r.is_empty());
    let (Some(record), false) = (record, form.signup_id.is_empty()) else {
        return again(Flash::Problem(NEEDS_SCRIPT_SIGNUP.into()));
    };
    let account = match accounts::signup_finish(&state, &addr, &form.signup_id, &record).await {
        Ok(accounts::Signed::Active(account)) | Ok(accounts::Signed::Pending(account)) => account,
        Err(accounts::SignupError::Internal(e)) => return internal(e),
        Err(accounts::SignupError::Problem {
            field: Some(accounts::SignupField::Username),
            message,
        }) => return again(Flash::Field("username", message)),
        Err(e) => return again(Flash::Problem(capitalize(&e.to_string()))),
    };
    let address = format!("{}@{}", account.username, state.config().domain);
    if mode == SignupMode::Approval {
        page(
            "Request sent",
            None,
            html! {
                p role="status" class="notice done" { (icon("✓")) span { "Thanks. Your request for " (address) " is waiting for an Admin." } }
                p { "Once it is approved, " a href="/login" { "log in" } " with your address and password, here or in the app." }
            },
        )
        .into_response()
    } else {
        page(
            "Account created",
            None,
            html! {
                p role="status" class="notice done" { (icon("✓")) span { "Your address is " strong { (address) } "." } }
                p { a href="/login" { "Log in" } " to open the app, or log in from the app with your address and password." }
            },
        )
        .into_response()
    }
}

/// Said when a password form comes without what its script adds.
const NEEDS_SCRIPT: &str = "This page needs JavaScript to check your password in the browser, and it did not run. Turn JavaScript on and reload the page, or log in with the app instead.";
/// The same, on the sign-up page, where there is no account to log in with yet.
const NEEDS_SCRIPT_SIGNUP: &str = "This page needs JavaScript to check your password in the browser, and it did not run. Turn JavaScript on and reload the page, or sign up in the app instead.";

// --- log in and out -------------------------------------------------------

#[derive(Deserialize)]
struct LoginForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    next: String,
    /// Set by the page's script: the OPAQUE login under way and its last
    /// message. Without the script there is a password instead, which is
    /// not used.
    #[serde(default)]
    login_id: String,
    #[serde(default)]
    finalization: String,
}

#[derive(Deserialize, Default)]
struct NextPage {
    #[serde(default)]
    next: String,
}

/// Where to go after logging in: only an app asking for approval, so the
/// login form cannot be made to send people elsewhere. Nothing that could
/// not go in a `Location` header, either.
pub(crate) fn after_login(next: &str) -> &str {
    if (next.starts_with("/oauth/authorize?") || next == "/device" || next.starts_with("/device?"))
        && !next.chars().any(char::is_control)
        && HeaderValue::from_str(next).is_ok()
    {
        next
    } else {
        "/account"
    }
}

/// The login page, coming back to `next` (an app's approval page).
pub(crate) fn login_url(next: &str) -> String {
    let mut url = url::Url::parse("http://x/login").expect("a valid URL");
    url.query_pairs_mut().append_pair("next", next);
    format!("/login?{}", url.query().unwrap_or_default())
}

pub(crate) fn login_form(name: &str, next: &str, f: Flash) -> Response {
    let app_login = if next.is_empty() {
        "/login/app".to_string()
    } else {
        let mut url = url::Url::parse("http://x/login/app").expect("a valid URL");
        url.query_pairs_mut().append_pair("next", next);
        format!("/login/app?{}", url.query().unwrap_or_default())
    };
    password::with_scripts(page(
        "Log in",
        None,
        html! {
            (flash(&f))
            (password::needs_script("Logging in with a password", html! { "You can " a href=(app_login) { "log in with the Hermod app" } " instead: the app approves this browser." }))
            (password::script_problem())
            @if !next.is_empty() {
                p { "Log in to approve the app." }
            }
            form class="card" method="post" action="/login" data-opaque="login" {
                input type="hidden" name="next" value=(next);
                input type="hidden" name="login_id" value="";
                input type="hidden" name="finalization" value="";
                (field(&f, "username", "Address", None, |described, invalid| html! {
                    input type="text" id="username" name="username" value=(name) required
                        autocomplete="username webauthn" autocapitalize="none" spellcheck="false"
                        aria-describedby=[described] aria-invalid=[invalid];
                }))
                (field(&f, "password", "Password", None, |described, invalid| html! {
                    input type="password" id="password" name="password" required autocomplete="current-password"
                        aria-describedby=[described] aria-invalid=[invalid];
                }))
                div class="actions" {
                    button type="submit" class="primary" { "Log in" }
                }
            }
            section class="card" data-passkeys hidden aria-labelledby="passkey-heading" {
                h2 id="passkey-heading" { "Or use a passkey" }
                p { "If you added a passkey to your account, log in with it. No address or password needed." }
                button type="button" id="passkey-login" data-next=(next) { "Log in with a passkey" }
            }
            p { "Is the app logged in as you on another device? " a href=(app_login) { "Log in with the app" } "." }
            p { "No account yet? " a href="/signup" { "Sign up" } "." }
            (password::scripts())
        },
    ))
}

async fn login_page(
    State(state): State<AppState>,
    jar: CookieJar,
    axum::extract::Query(NextPage { next }): axum::extract::Query<NextPage>,
) -> Response {
    let next = after_login(&next);
    if session(&state, &jar).await.is_some() {
        return Redirect::to(next).into_response();
    }
    let next = if next == "/account" { "" } else { next };
    login_form("", next, Flash::None)
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> Response {
    if !same_site(&headers) {
        return forbidden();
    }
    let addr = state.client_addr(peer, &headers);
    let again = |f: Flash| login_form(&form.username, &form.next, f);
    let finalization = hermod_proto::from_b64(&form.finalization).filter(|f| !f.is_empty());
    let (Some(finalization), false) = (finalization, form.login_id.is_empty()) else {
        return again(Flash::Problem(NEEDS_SCRIPT.into()));
    };
    match state
        .password_login_finish(&addr, &form.login_id, &finalization)
        .await
    {
        Ok(LoginStep::Done(account)) => {
            security::logged_in(&state, &addr, jar, &account, &form.next, "web login").await
        }
        Ok(LoginStep::SecondFactor { id, totp, passkeys }) => {
            security::code_page(&id, after_login(&form.next), totp, passkeys, &Flash::None)
        }
        Err(AuthError::Internal(e)) => internal(e),
        Err(AuthError::TooMany) => slow_down(),
        Err(e) => again(Flash::Problem(capitalize(&e.to_string()))),
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if let Err(e) = state.db().revoke_token(s.token_id).await {
        return internal(e);
    }
    let gone = Cookie::build((COOKIE, ""))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        .build();
    (
        jar.remove(gone),
        page(
            "Logged out",
            None,
            html! {
                p role="status" class="notice done" { (icon("✓")) span { "You are logged out." } }
                p { a href="/login" { "Log in again" } }
            },
        ),
    )
        .into_response()
}

// --- account --------------------------------------------------------------

async fn account(State(state): State<AppState>, jar: CookieJar) -> Response {
    match session(&state, &jar).await {
        Some(s) => account_page(&state, &s, Flash::None).await,
        None => Redirect::to("/login").into_response(),
    }
}

pub(crate) async fn account_page(state: &AppState, s: &TokenUse, f: Flash) -> Response {
    let devices = match state.db().devices(s.account.id).await {
        Ok(d) => d,
        Err(e) => return internal(e),
    };
    let security = match security::account_section(state, s, &f).await {
        Ok(section) => section,
        Err(e) => return internal(e),
    };
    let address = format!("{}@{}", s.account.username, state.config().domain);
    page(
        "Your account",
        Some(s),
        html! {
            (flash(&f))
            p class="lead" { "Your address is " strong { (address) } "." }
            @if s.account.is_admin() {
                p { "You are an Admin of this server. " a href="/admin" { "Manage sign-ups and accounts" } "." }
            }

            section class="card" {
                h2 { "Log in to the app" }
                p { "Get a link or QR code that logs the Hermod app in without your password." }
                form method="post" action="/account/link" {
                    (csrf_field(s))
                    button type="submit" class="primary" { "Get a login link" }
                }
            }

            section class="card" {
                h2 { "Apps and devices" }
                @if devices.is_empty() {
                    p { "No devices or apps are logged in." }
                } @else {
                    p { "These devices and apps are logged in to your account, including other apps you allowed. If you do not recognize one, log it out and change your password." }
                    ul class="rows" {
                        @for d in &devices {
                            li {
                                span class="what" {
                                    strong { (d.label) }
                                    span class="muted small" {
                                        ", logged in " (when(d.created_at))
                                        @if let Some(used) = d.last_used_at { ", last used " (when(used)) }
                                        ". "
                                    }
                                }
                                form class="inline" method="post" action="/account/devices" {
                                    (csrf_field(s))
                                    input type="hidden" name="device" value=(d.id);
                                    button type="submit" class="danger compact" { "Log out " (d.label) }
                                }
                            }
                        }
                    }
                }
            }

            (security)

            section class="card" {
                h2 { "Password" }
                p { a href="/account/password" { "Change your password, or add a passkey" } ". Changing the password logs out every other browser and device." }
            }

            section class="card" {
                h2 { "Log out" }
                form method="post" action="/logout" {
                    (csrf_field(s))
                    button type="submit" { "Log out of this browser" }
                }
            }
        },
    )
    .into_response()
}

async fn make_link(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    let token = match state
        .db()
        .issue_token(s.account.id, TokenKind::Link, "")
        .await
    {
        Ok(token) => token,
        Err(e) => return internal(e),
    };
    let address = format!("{}@{}", s.account.username, state.config().domain);
    let mut link = url::Url::parse("hermod://login").expect("valid URL");
    link.query_pairs_mut()
        .append_pair("address", &address)
        .append_pair("server", &websocket_url(state.config(), &headers))
        .append_pair("token", &token);
    let link = link.to_string();
    let qr = crate::security::qr_svg(&link);
    tracing::info!(
        user = hermod_server::who!(&s.account.username),
        "made a login link"
    );
    page(
        "Login link",
        Some(&s),
        html! {
            p class="notice problem" { (icon("!")) span { "It works once, for the next 10 minutes. Anyone who has it can log in as you, so do not share it." } }
            div class="card" {
                p class="lead" { a href=(link) { "Open Hermod and log in as " (address) } }
                @if let Some(svg) = qr {
                    figure class="qr" {
                        div role="img" aria-label="QR code of the login link" { (PreEscaped(svg)) }
                        figcaption { "Scan this with a phone that has Hermod." }
                    }
                }
                div class="field" {
                    label for="link" { "Login link" }
                    input type="text" id="link" class="mono" value=(link) readonly;
                }
                p class="hint" { "The link opens the app if it is installed and has registered hermod links; the app does that when it first runs." }
            }
            p { a href="/account" { "Back to your account" } }
        },
    )
    .into_response()
}

async fn password_page(State(state): State<AppState>, jar: CookieJar) -> Response {
    match session(&state, &jar).await {
        Some(s) => password_view(&state, &s, Flash::None),
        None => Redirect::to("/login").into_response(),
    }
}

/// The password page: changing the password, and adding a passkey. Both
/// need its script.
fn password_view(state: &AppState, s: &TokenUse, f: Flash) -> Response {
    let address = format!("{}@{}", s.account.username, state.config().domain);
    password::with_scripts(page(
        "Password and passkeys",
        Some(s),
        html! {
            (flash(&f))
            (password::needs_script("Changing your password or adding a passkey", html! { "Turn it on and reload this page." }))
            (password::script_problem())
            section class="card" aria-labelledby="password-heading" {
                h2 id="password-heading" { "Change password" }
                p { "Changing it logs out every other browser and device. Your passwords are checked here, in the browser, and never sent." }
                form method="post" action="/account/password" data-opaque="change" {
                    (csrf_field(s))
                    input type="hidden" name="change_id" value="";
                    input type="hidden" name="finalization" value="";
                    input type="hidden" name="record" value="";
                    input type="text" name="username" value=(address) autocomplete="username" hidden;
                    (field(&f, "current", "Current password", None, |described, invalid| html! {
                        input type="password" id="current" name="current" required autocomplete="current-password"
                            aria-describedby=[described] aria-invalid=[invalid];
                    }))
                    (field(&f, "new", "New password",
                        Some(html! { "At least 8 characters." }),
                        |described, invalid| html! {
                            input type="password" id="new" name="new" required minlength="8" maxlength="256"
                                autocomplete="new-password" aria-describedby=[described] aria-invalid=[invalid];
                        }))
                    (field(&f, "confirm", "Confirm new password", None, |described, invalid| html! {
                        input type="password" id="confirm" name="confirm" required autocomplete="new-password"
                            aria-describedby=[described] aria-invalid=[invalid];
                    }))
                    div class="actions" {
                        button type="submit" class="primary" { "Change password" }
                    }
                }
            }
            section class="card" id="passkeys" aria-labelledby="passkeys-heading" {
                h2 id="passkeys-heading" { "Add a passkey" }
                p { "A passkey logs you in without a password, with your fingerprint, face, screen lock or security key. It is kept by your device or password manager." }
                p data-passkeys hidden { "Your browser will ask where to save it." }
                form method="post" action="/account/passkeys/start" data-passkeys hidden {
                    (csrf_field(s))
                    (field(&f, "name", "Passkey name", Some(html! { "So you can tell your passkeys apart, like Phone or Security key." }), |described, invalid| html! {
                        input type="text" id="name" name="name" maxlength="60" autocomplete="off"
                            aria-describedby=[described] aria-invalid=[invalid];
                    }))
                    div class="actions" {
                        button type="submit" id="passkey-add" class="primary" { "Add a passkey" }
                    }
                }
                div id="passkey-added" tabindex="-1" hidden {
                    p role="status" class="notice done" {}
                    div class="codes" hidden {
                        h3 { "Your backup codes" }
                        ol class="codes mono" {}
                    }
                }
            }
            p { a href="/account" { "Back to your account" } }
            (password::scripts())
        },
    ))
}

#[derive(Deserialize)]
struct PasswordForm {
    csrf: String,
    /// Set by the page's script: the change under way, the last message of
    /// the login with the current password, and the new one's record.
    #[serde(default)]
    change_id: String,
    #[serde(default)]
    finalization: String,
    #[serde(default)]
    record: String,
}

async fn change_password(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<PasswordForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    let addr = state.client_addr(peer, &headers);
    let (Some(finalization), Some(record)) = (
        hermod_proto::from_b64(&form.finalization).filter(|f| !f.is_empty()),
        hermod_proto::from_b64(&form.record).filter(|r| !r.is_empty()),
    ) else {
        return password_view(&state, &s, Flash::Problem(NEEDS_SCRIPT.into()));
    };
    match accounts::change_password_finish(
        &state,
        &addr,
        &s.account,
        None,
        &form.change_id,
        &finalization,
        &record,
    )
    .await
    {
        Ok(_) => {}
        Err(accounts::PasswordError::Internal(e)) => return internal(e),
        Err(accounts::PasswordError::WrongCurrent) => {
            let f = Flash::Field("current", "Current password is wrong.".into());
            return password_view(&state, &s, f);
        }
        Err(e) => return password_view(&state, &s, Flash::Problem(capitalize(&e.to_string()))),
    }
    // Every login of the account ended, this browser's too: start a fresh
    // session here.
    let token = match state
        .db()
        .issue_token(s.account.id, TokenKind::Web, "Browser")
        .await
    {
        Ok(token) => token,
        Err(e) => return internal(e),
    };
    let Ok(Some(fresh)) = state.db().use_token(&token, TokenKind::Web).await else {
        return internal(anyhow::anyhow!("new session not found"));
    };
    tracing::info!(
        user = hermod_server::who!(&s.account.username),
        "changed password on the web"
    );
    let response = account_page(
        &state,
        &fresh,
        Flash::Ok("Password changed. Every other browser and device is logged out.".into()),
    )
    .await;
    (jar.add(session_cookie(token)), response).into_response()
}

#[derive(Deserialize)]
struct DeviceForm {
    csrf: String,
    device: i64,
}

async fn forget_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<DeviceForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    let f = match state.db().revoke_device(s.account.id, form.device).await {
        Ok(true) => {
            state.kick_device(
                s.account.id,
                form.device,
                "This device was logged out from the account page.",
            );
            Flash::Ok("That device is logged out.".into())
        }
        Ok(false) => Flash::Problem("That device was already logged out.".into()),
        Err(e) => return internal(e),
    };
    account_page(&state, &s, f).await
}

// --- admin ----------------------------------------------------------------

async fn admin_page(State(state): State<AppState>, jar: CookieJar) -> Response {
    match session(&state, &jar).await {
        Some(s) if s.account.is_admin() => admin_view(&state, &s, Flash::None).await,
        Some(s) => not_admin(&s),
        None => Redirect::to("/login").into_response(),
    }
}

fn not_admin(s: &TokenUse) -> Response {
    (
        StatusCode::FORBIDDEN,
        page(
            "Admins only",
            Some(s),
            html! { p role="alert" { "Only Admins of this server can open this page." } },
        ),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AdminForm {
    csrf: String,
    action: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    public: String,
    #[serde(default)]
    operation: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    amount: String,
}

/// The most members a channel can have, as the form gives it: a number,
/// 0 for no limit, or nothing for the server's number.
fn members_most(typed: &str) -> Result<Option<u32>, String> {
    let typed = typed.trim();
    match typed.parse::<u32>() {
        _ if typed.is_empty() => Ok(None),
        Ok(most) if most <= hermod_proto::MOST_CHANNEL_LIMIT => Ok(Some(most)),
        _ => Err(
            "Give a number of members, 0 for no limit, or leave the field empty for the server's number."
                .into(),
        ),
    }
}

fn channel_line(c: &hermod_proto::ServerChannel, domain: &str, server: u32) -> String {
    let what = hermod_proto::channel_address(&c.name, domain);
    let members = match c.members {
        1 => "1 member".to_string(),
        n => format!("{n} members"),
    };
    let most = match (c.members_most, server) {
        (Some(0), _) => "no limit, set for this channel".to_string(),
        (Some(own), _) => format!("at most {own}, set for this channel"),
        (None, 0) => "no limit".to_string(),
        (None, server) => format!("at most {server}"),
    };
    let mut line = format!("{what}: {members}, {most}");
    if c.delisted {
        line.push_str(", delisted");
    }
    if c.joins_locked {
        line.push_str(", joins locked");
    }
    if !c.suspensions.is_empty() {
        line.push_str(", suspended");
    }
    line
}

async fn closure_page(state: &AppState, s: &TokenUse, form: AdminForm) -> Response {
    use hermod_proto::{binding::Id, from_b64, record::Digest, to_b64};
    use hermod_server::web_api::Closure;
    let name = form.name;
    let request = if form.action == "review_closure" {
        AdminRequest::ReviewClosure {
            name,
            operation: Id::fresh(),
        }
    } else {
        let operation = from_b64(&form.operation)
            .and_then(|value| value.try_into().ok())
            .map(Id);
        let subject = from_b64(&form.subject)
            .and_then(|value| value.try_into().ok())
            .map(Digest);
        let (Some(operation), Some(subject)) = (operation, subject) else {
            return admin_view(state, s, Flash::Problem("Review the account again.".into())).await;
        };
        AdminRequest::FinalClosure {
            name,
            operation,
            subject,
            confirmed: true,
        }
    };
    match state.staff_closure(s,request).await {
        Ok(Closure::Review{name,operation,subject})=>page("Close account",Some(s),html!{
            section class="card" {
                h2 { "Permanently close " (name) "?" }
                p { "This signs them out and deletes their account. Channels without another Owner or an accepted successor end for everyone. A suspended account loses every private channel it owns, even with a successor. This cannot be undone." }
                p { "To stop access temporarily, disable the account instead." }
                a href="/admin" { "Cancel" }
                form method="post" action="/admin" {
                    (csrf_field(s))
                    input type="hidden" name="action" value="confirm_closure";
                    input type="hidden" name="name" value=(name);
                    input type="hidden" name="operation" value=(to_b64(&operation.0));
                    input type="hidden" name="subject" value=(to_b64(&subject.0));
                    button type="submit" class="danger" { "Permanently close " (name) }
                }
            }
        }).into_response(),
        Ok(Closure::Completed(message))=>admin_view(state,s,Flash::Ok(message)).await,
        Err(problem)=>admin_view(state,s,Flash::Problem(problem)).await,
    }
}

async fn admin_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<AdminForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if !s.account.is_admin() {
        return not_admin(&s);
    }
    let name = form.name.clone();
    let request = match form.action.as_str() {
        "review_closure" | "confirm_closure" => return closure_page(&state, &s, form).await,
        "set_signups" => match SignupMode::parse(&form.mode) {
            Some(mode) => AdminRequest::SetSettings {
                change: hermod_proto::SettingsChange {
                    signups: Some(mode),
                    ..Default::default()
                },
            },
            None => {
                return admin_view(&state, &s, Flash::Problem("Choose who can sign up.".into()))
                    .await;
            }
        },
        "approve" => AdminRequest::Approve { name },
        "reject" => AdminRequest::Reject { name },
        "approve_bot" => AdminRequest::ApproveBot { name },
        "reject_bot" => AdminRequest::RejectBot { name },
        "disable" => AdminRequest::Disable { name },
        "enable" => AdminRequest::Enable { name },
        "announce" => AdminRequest::Announce { text: form.text },
        "channel_members" => {
            let selected = form.public.split_once('.').and_then(|(key, rev)| {
                Some((
                    hermod_proto::PublicChannelRef(hermod_proto::from_b64(key)?.try_into().ok()?),
                    rev.parse().ok()?,
                ))
            });
            let Some((reference, revision)) = selected else {
                return admin_view(
                    &state,
                    &s,
                    Flash::Problem("Select a public channel.".into()),
                )
                .await;
            };
            match members_most(&form.amount) {
                Ok(most) => AdminRequest::SetChannelMembers {
                    reference,
                    revision,
                    operation: form.operation,
                    most,
                },
                Err(problem) => return admin_view(&state, &s, Flash::Problem(problem)).await,
            }
        }
        "motd" => AdminRequest::SetMotd {
            motd: Some(form.text).filter(|t| !t.trim().is_empty()),
        },
        _ => {
            return admin_view(
                &state,
                &s,
                Flash::Problem("Something went wrong. Reload the page and try again.".into()),
            )
            .await;
        }
    };
    let f = match state.admin_apply(s.account.id, request).await {
        Ok(Some(done)) => {
            state.broadcast_admin_state().await;
            Flash::Ok(done)
        }
        Ok(None) => Flash::None,
        Err(problem) => Flash::Problem(capitalize(&problem)),
    };
    admin_view(&state, &s, f).await
}

async fn admin_view(state: &AppState, s: &TokenUse, f: Flash) -> Response {
    let (mode, pending, accounts, bots, motd, channels) = match tokio::try_join!(
        state.db().signup_mode(),
        state.db().pending_signups(),
        state.db().account_list(),
        state.db().pending_bots(),
        state.current_motd(),
        // How many are in each right now is not shown here.
        state.db().server_channels(|_| 0)
    ) {
        Ok(all) => all,
        Err(e) => return internal(e),
    };
    let rules = state.settings().channels;
    let limit_words = |most: u32| match most {
        0 => "any number of members".to_string(),
        1 => "1 member".to_string(),
        n => format!("{n} members"),
    };
    let action_form = |action: &'static str, name: &str, label: String, class: &'static str| {
        html! {
            form class="inline" method="post" action="/admin" {
                (csrf_field(s))
                input type="hidden" name="action" value=(action);
                input type="hidden" name="name" value=(name);
                button type="submit" class=(class) { (label) }
            }
        }
    };
    page(
        "Server admin",
        Some(s),
        html! {
            (flash(&f))
            p { "Admins decide who gets an account; Owners also choose who can sign up. Messages, voice, and everyone's contact and channel lists are end-to-end encrypted: the server, and so anyone running it, cannot hear or read them. Like other chat servers, it does see who is connected and who talks with whom. It also knows each public channel's name, every channel's rules and staff, and who is in a channel while they are connected." }

            section class="card" {
                h2 { "Sign-ups" }
                p { "Currently " (describe_signups(mode)) "." }
                @if s.account.is_owner() { form method="post" action="/admin" {
                    (csrf_field(s))
                    input type="hidden" name="action" value="set_signups";
                    fieldset {
                        legend { "Who can sign up" }
                        @for (value, label) in [("closed", "Admins only (invites still work)"), ("approval", "Anyone, with Admin approval"), ("open", "Anyone")] {
                            div class="choice" {
                                input type="radio" id={ "mode-" (value) } name="mode" value=(value) checked[mode.as_str() == value];
                                label for={ "mode-" (value) } { (label) }
                            }
                        }
                    }
                    button type="submit" class="primary" { "Save" }
                } } @else { p { "Only server Owners can change this." } }
            }

            section class="card" {
                h2 { "Announcement" }
                p { "Goes to everyone: now to people who are online, and to others when they next log in within " (state.settings().announcement_days) " days. It comes from the server, so it is not end-to-end encrypted." }
                form method="post" action="/admin" {
                    (csrf_field(s))
                    input type="hidden" name="action" value="announce";
                    div class="field" {
                        label for="announce-text" { "Announcement" }
                        textarea id="announce-text" name="text" rows="4" maxlength=(hermod_proto::MAX_ANNOUNCEMENT_CHARS) required {}
                    }
                    button type="submit" class="primary" { "Send to everyone" }
                }
            }

            section class="card" {
                h2 { "Message of the day" }
                p { "Shown at login: what this server is for, its rules, who runs it. Apps show it again when it changes. Leave it empty for none." }
                form method="post" action="/admin" {
                    (csrf_field(s))
                    input type="hidden" name="action" value="motd";
                    div class="field" {
                        label for="motd-text" { "Message of the day" }
                        textarea id="motd-text" name="text" rows="6" maxlength=(hermod_proto::MAX_ANNOUNCEMENT_CHARS) {
                            (motd.unwrap_or_default())
                        }
                    }
                    button type="submit" class="primary" { "Save" }
                }
            }

            section class="card" {
                h2 { "Waiting for approval (" (pending.len()) ")" }
                @if pending.is_empty() {
                    p { "Nobody is waiting." }
                } @else {
                ul class="rows" {
                    @for p in &pending {
                        li {
                            div class="what" {
                                h3 { (p.name) }
                                p class="muted small" { "Requested " (when(p.requested_at)) "." }
                                @if !p.note.is_empty() {
                                    p { "They wrote: " }
                                    blockquote { (p.note) }
                                }
                            }
                            div class="buttons" {
                                (action_form("approve", &p.name, format!("Approve {}", p.name), "primary compact"))
                                (action_form("reject", &p.name, format!("Reject {}", p.name), "danger compact"))
                            }
                        }
                    }
                }
                }
            }

            section class="card" {
                h2 { "Bot requests (" (bots.len()) ")" }
                p { "Programs such as bridges or voice assistants can ask for the bot label. Once approved, people see that the account is a bot, not a person." }
                @if bots.is_empty() {
                    p { "No bot is waiting." }
                } @else {
                ul class="rows" {
                    @for b in &bots {
                        li {
                            div class="what" {
                                h3 { (b.name) }
                                p class="muted small" { "Requested " (when(b.requested_at)) "." }
                                p { "What it does and who runs it:" }
                                blockquote { (b.about) }
                            }
                            div class="buttons" {
                                (action_form("approve_bot", &b.name, format!("Approve {} as a bot", b.name), "primary compact"))
                                (action_form("reject_bot", &b.name, format!("Reject {} as a bot", b.name), "danger compact"))
                            }
                        }
                    }
                }
                }
            }

            section class="card" {
                h2 { "Members per channel" }
                p { "A channel's members are the accounts that opened it in the last " (hermod_proto::ACTIVE_MEMBER_DAYS) " days, from this server or another. An invite-only channel can have " (limit_words(rules.private_members)) " and a public channel " (limit_words(rules.public_members)) ", unless you give a public channel its own number here. Those who are members already stay." }
                @if channels.is_empty() {
                    p { "This server has no channels." }
                } @else {
                    form method="post" action="/admin" {
                        (csrf_field(s))
                        input type="hidden" name="action" value="channel_members";
                        input type="hidden" name="operation" value=(hermod_server::web_api::staff_operation());
                        div class="field" {
                            label for="members-room" { "Channel" }
                            select id="members-room" name="public" required {
                                @for c in &channels {
                                    option value={ (hermod_proto::to_b64(&c.reference.0)) "." (c.revision) } { (channel_line(c, &state.config().domain, rules.public_members)) }
                                }
                            }
                        }
                        div class="field" {
                            label for="members-amount" { "Most members this channel can have" }
                            p class="hint" id="members-hint" { "0 is no limit. Leave it empty to follow the server's number for its kind." }
                            input type="number" id="members-amount" name="amount" min="0" max=(hermod_proto::MOST_CHANNEL_LIMIT) aria-describedby="members-hint";
                        }
                        button type="submit" { "Set the most members" }
                    }
                }
            }

            section class="card" {
                h2 { "Accounts (" (accounts.len()) ")" }
                ul class="rows" {
                    @for a in &accounts {
                        li {
                            span class="what" {
                                (a.name)
                                @if let Some(role) = a.role { ", " (hermod_server::db::role_word(role)) }
                                @if a.bot { ", bot" }
                                @if a.disabled { ", disabled" }
                                @if let Some(until) = a.suspended_until { ", suspended until " (when(until)) }
                                @if a.restricted { ", kept out of public channels" }
                                @if a.local_locked { ", local to this server, set by the Admins" } @else if a.local { ", local to this server" }
                                ". "
                            }
                            a href=(crate::reports::account_path(&a.name)) { "Warn, suspend or restrict " (a.name) }
                            @if a.bot {
                                (action_form("reject_bot", &a.name, format!("Remove bot label from {}", a.name), "compact"))
                            }
                            @if a.name != s.account.username {
                                @if a.disabled {
                                    (action_form("enable", &a.name, format!("Enable {}", a.name), "compact"))
                                } @else {
                                    (action_form("disable", &a.name, format!("Disable {}", a.name), "danger compact"))
                                }
                                @if a.role < s.account.role {
                                    (action_form("review_closure", &a.name, format!("Review closing {}", a.name), "compact"))
                                }
                            }
                        }
                    }
                }
            }

            p class="hint" { "Owners can give accounts a role in the app, or on the server with " code { "hermod-server user make-admin NAME" } "." }
        },
    )
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_channels_members_are_a_number_or_left_empty() {
        assert_eq!(members_most(" 40 "), Ok(Some(40)));
        assert_eq!(members_most("0"), Ok(Some(0)));
        assert_eq!(members_most(""), Ok(None));
        for bad in ["-1", "many", "1.5", "100001"] {
            assert!(members_most(bad).is_err(), "{bad}");
        }
        let mut channel = hermod_proto::ServerChannel {
            reference: hermod_proto::PublicChannelRef([1; 16]),
            revision: 2,
            name: "General".into(),
            created_at: 0,
            owners: vec!["kim@example.org".into()],
            members: 12,
            members_most: None,
            online: 0,
            suspensions: vec![],
            joins_locked: false,
            delisted: false,
        };
        assert_eq!(
            channel_line(&channel, "example.org", 1000),
            "#General@example.org: 12 members, at most 1000"
        );
        channel.members = 1;
        channel.members_most = Some(40);
        assert_eq!(
            channel_line(&channel, "example.org", 100),
            "#General@example.org: 1 member, at most 40, set for this channel"
        );
        channel.members_most = Some(0);
        assert!(
            channel_line(&channel, "example.org", 100).ends_with("no limit, set for this channel")
        );
        channel.members_most = None;
        assert!(channel_line(&channel, "example.org", 0).ends_with("1 member, no limit"));
    }

    #[test]
    fn dates() {
        assert_eq!(when(0), "1970-01-01 00:00 UTC");
        assert_eq!(when(1_798_761_600 + 3_723), "2027-01-01 01:02 UTC");
        assert_eq!(when(951_782_400), "2000-02-29 00:00 UTC");
    }

    #[test]
    fn same_site_checks() {
        let mut h = HeaderMap::new();
        assert!(same_site(&h), "no browser headers: not a browser");
        h.insert(header::HOST, HeaderValue::from_static("hermod.example.org"));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!same_site(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://hermod.example.org"),
        );
        assert!(same_site(&h));
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!same_site(&h));
    }

    #[test]
    fn after_login_goes_only_to_an_approval_page() {
        assert_eq!(
            after_login("/oauth/authorize?client_id=x"),
            "/oauth/authorize?client_id=x"
        );
        assert_eq!(after_login("https://example.net/"), "/account");
        assert_eq!(
            after_login("/oauth/authorize?x=\r\nSet-Cookie: a"),
            "/account"
        );
        assert_eq!(after_login("/oauth/authorize?x=\u{7f}"), "/account");
    }
}
