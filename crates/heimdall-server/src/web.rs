//! The server's web pages: sign up, log in, an account page that hands a
//! one-time login link (and QR code) to the app, and the admin page.
//!
//! Plain HTML forms, no JavaScript, so they work with any browser and
//! screen reader. Security:
//! - Sessions are random 256-bit tokens, stored hashed, in a
//!   `__Host-` cookie that is `Secure`, `HttpOnly` and `SameSite=Strict`.
//! - Every form a logged-in user sends carries a per-session CSRF value,
//!   compared in constant time, and every POST must come from this site
//!   (`Sec-Fetch-Site`, else `Origin`).
//! - A strict Content-Security-Policy (no scripts at all), no framing, no
//!   referrer (login links carry a token), and nothing is cached.
//! - Log-in and sign-up attempts are rate limited per client address.
//! - Passwords are hashed with Argon2id; changing yours logs out every
//!   other session and device.

use std::net::SocketAddr;
use std::num::NonZeroU32;

use axum::Router;
use axum::extract::{ConnectInfo, Form, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use heimdall_proto::{AdminRequest, SignupMode};
use maud::{DOCTYPE, Markup, PreEscaped, html};
use serde::Deserialize;

use crate::db::{AuthError, NewAccount, TokenKind, TokenUse};
use crate::{AppState, SERVER_NAME, admin, client_addr};

const COOKIE: &str = "__Host-heimdall";

/// Log-in and sign-up attempts allowed per client address.
pub(crate) struct Limits {
    forms: DefaultKeyedRateLimiter<String>,
    /// Per IPv6 /48, a site's usual allocation, so one with thousands of
    /// /64s to pick from cannot multiply the limit above.
    sites: DefaultKeyedRateLimiter<String>,
}

impl Default for Limits {
    fn default() -> Self {
        // A burst of 10, then one every 6 seconds.
        let quota = Quota::per_minute(NonZeroU32::new(10).unwrap());
        // A burst of 30, then one every 2 seconds, for a whole site.
        let site = Quota::per_minute(NonZeroU32::new(30).unwrap());
        Limits {
            forms: RateLimiter::keyed(quota),
            sites: RateLimiter::keyed(site),
        }
    }
}

impl Limits {
    pub(crate) fn allow(&self, addr: &str) -> bool {
        // The narrower limit first: a refusal there uses up nothing else.
        self.forms.check_key(&limit_key(addr)).is_ok()
            && site_key(addr).is_none_or(|site| self.sites.check_key(&site).is_ok())
    }

    pub(crate) fn tidy(&self) {
        self.forms.retain_recent();
        self.sites.retain_recent();
    }
}

/// The IPv6 /48 an address is in; None for IPv4.
fn site_key(addr: &str) -> Option<String> {
    match addr.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => {
            ipnet::Ipv6Net::new(v6, 48)
                .ok()
                .map(|net| net.trunc().to_string())
        }
        _ => None,
    }
}

/// Whose attempts an address counts toward. One IPv6 host usually has a
/// whole /64 to pick addresses from, so those count as one.
pub(crate) fn limit_key(addr: &str) -> String {
    match addr.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        Ok(ip) => ip.to_string(),
        Err(_) => addr.to_string(),
    }
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(home))
        .route("/style.css", get(style))
        .route("/signup", get(signup_page).post(signup))
        .route("/login", get(login_page).post(login))
        .route("/logout", axum::routing::post(logout))
        .route("/account", get(account))
        .route("/account/link", axum::routing::post(make_link))
        .route("/account/password", axum::routing::post(change_password))
        .route("/account/devices", axum::routing::post(forget_device))
        .route("/admin", get(admin_page).post(admin_action))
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

const STYLE: &str = r#":root { color-scheme: light dark; font-family: system-ui, sans-serif; line-height: 1.5; }
body { max-width: 40rem; margin: 0 auto; padding: 1rem; }
nav ul { list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 1rem; }
label { display: block; margin-top: 1rem; font-weight: 600; }
input[type=text], input[type=password], textarea { display: block; width: 100%; box-sizing: border-box; font: inherit; padding: .4rem; }
button { font: inherit; margin-top: 1rem; padding: .4rem .9rem; }
.inline { display: inline; }
.inline button { margin: 0 .5rem 0 0; }
fieldset { margin-top: 1rem; }
fieldset label { display: inline; font-weight: normal; margin: 0 1rem 0 .25rem; }
.hint { font-size: .95em; margin: .2rem 0 0; }
[role=alert] { border-left: .3rem solid #c00; padding-left: .6rem; }
[role=status] { border-left: .3rem solid #080; padding-left: .6rem; }
.qr svg { width: 16rem; height: 16rem; background: #fff; padding: .5rem; }
:focus-visible { outline: 3px solid #1a73e8; outline-offset: 2px; }
"#;

// --- page parts -----------------------------------------------------------

enum Flash {
    None,
    Ok(String),
    Problem(String),
}

fn flash(f: &Flash) -> Markup {
    html! {
        @match f {
            Flash::None => {},
            Flash::Ok(text) => p role="status" { (text) },
            Flash::Problem(text) => p role="alert" { (text) },
        }
    }
}

pub(crate) fn page(title: &str, session: Option<&TokenUse>, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="referrer" content="no-referrer";
                title { (title) " - Heimdall" }
                link rel="stylesheet" href="/style.css";
            }
            body {
                header {
                    nav aria-label="Site" {
                        ul {
                            li { a href="/" { "Home" } }
                            @if let Some(s) = session {
                                li { a href="/account" { "Your account" } }
                                @if s.account.admin {
                                    li { a href="/admin" { "Admin" } }
                                }
                            } @else {
                                li { a href="/login" { "Log in" } }
                                li { a href="/signup" { "Sign up" } }
                            }
                        }
                    }
                }
                main {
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
        page(title, None, html! { p role="alert" { (text) } }),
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

/// Unix time as a plain UTC date and time.
fn when(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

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
    match state.db.use_token(&token, TokenKind::Web).await {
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
async fn checked(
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

fn session_cookie(token: String) -> Cookie<'static> {
    Cookie::build((COOKIE, token))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        // No expiry: the browser drops it when closed, and the server
        // ends the session after 12 hours regardless.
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
    let mode = state.db.signup_mode().await.unwrap_or_default();
    let domain = &state.config.domain;
    page(
        &format!("Heimdall for {domain}"),
        s.as_ref(),
        html! {
            p { "This is the push-to-talk server for " strong { (domain) } ". People here have addresses like kim@" (domain) "." }
            @if let Some(s) = &s {
                p { "You are logged in as " (s.account.username) "@" (domain) ". " a href="/account" { "Go to your account" } "." }
            } @else {
                p { a href="/login" { "Log in" } " to open the app from here or manage your devices." }
                @match mode {
                    SignupMode::Closed => p { "Sign-ups are closed. Ask an admin of this server for an account." },
                    SignupMode::Approval => p { a href="/signup" { "Ask for an account" } ". An admin approves each request." },
                    SignupMode::Open => p { a href="/signup" { "Sign up" } " for an account." },
                }
            }
            p class="hint" { (SERVER_NAME) }
        },
    )
    .into_response()
}

// --- sign up --------------------------------------------------------------

#[derive(Deserialize)]
struct SignupForm {
    username: String,
    password: String,
    confirm: String,
    #[serde(default)]
    note: String,
}

fn signup_form(state: &AppState, mode: SignupMode, name: &str, note: &str, f: Flash) -> Markup {
    let domain = &state.config.domain;
    let title = if mode == SignupMode::Approval {
        "Ask for an account"
    } else {
        "Sign up"
    };
    page(
        title,
        None,
        html! {
            (flash(&f))
            @if mode == SignupMode::Closed {
                p { "Sign-ups are closed. Ask an admin of this server for an account." }
            } @else {
                @if mode == SignupMode::Approval {
                    p { "An admin reads each request. You can log in once they approve yours." }
                }
                form method="post" action="/signup" {
                    label for="username" { "Name" }
                    input type="text" id="username" name="username" value=(name) required
                        autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32"
                        aria-describedby="username-hint";
                    p class="hint" id="username-hint" { "Your address will be NAME@" (domain) ". Letters, digits, dots, dashes and underscores." }
                    label for="password" { "Password" }
                    input type="password" id="password" name="password" required minlength="8" maxlength="256"
                        autocomplete="new-password" aria-describedby="password-hint";
                    p class="hint" id="password-hint" { "At least 8 characters. A long phrase is best; a password manager is better." }
                    label for="confirm" { "Password again" }
                    input type="password" id="confirm" name="confirm" required autocomplete="new-password";
                    @if mode == SignupMode::Approval {
                        label for="note" { "Note to the admins (optional)" }
                        textarea id="note" name="note" rows="3" maxlength="500" aria-describedby="note-hint" { (note) }
                        p class="hint" id="note-hint" { "Who you are, or who invited you." }
                    }
                    button type="submit" { (title) }
                }
            }
        },
    )
}

async fn signup_page(State(state): State<AppState>) -> Response {
    let mode = state.db.signup_mode().await.unwrap_or_default();
    signup_form(&state, mode, "", "", Flash::None).into_response()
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
    let addr = client_addr(peer, &headers);
    if !state.limits.allow(&addr) {
        return slow_down();
    }
    let mode = match state.db.signup_mode().await {
        Ok(mode) => mode,
        Err(e) => return internal(e),
    };
    let again = |problem: String| {
        signup_form(
            &state,
            mode,
            &form.username,
            &form.note,
            Flash::Problem(problem),
        )
        .into_response()
    };
    if mode == SignupMode::Closed {
        return signup_form(&state, mode, "", "", Flash::None).into_response();
    }
    if form.password != form.confirm {
        return again("The two passwords are different.".into());
    }
    let name = match state.config.local_name(&form.username) {
        Ok(name) => name,
        Err(problem) => return again(problem),
    };
    let kind = match mode {
        SignupMode::Approval => NewAccount::Pending {
            note: form.note.trim().to_string(),
        },
        _ => NewAccount::Active { admin: false },
    };
    let account = match state.db.create_account(&name, &form.password, kind).await {
        Ok(account) => account,
        Err(AuthError::Internal(e)) => return internal(e),
        Err(e) => return again(capitalize(&e.to_string())),
    };
    let address = format!("{}@{}", account.username, state.config.domain);
    if mode == SignupMode::Approval {
        tracing::info!(user = %account.username, addr = state.config.log_addr(&addr, false), "sign-up request");
        admin::announce_signup(&state, &account.username).await;
        page(
            "Request sent",
            None,
            html! {
                p role="status" { "Thanks. Your request for " (address) " is waiting for an admin." }
                p { "Once it is approved, " a href="/login" { "log in" } " with your address and password, here or in the app." }
            },
        )
        .into_response()
    } else {
        tracing::info!(user = %account.username, addr = state.config.log_addr(&addr, false), "new account");
        page(
            "Account created",
            None,
            html! {
                p role="status" { "Your address is " strong { (address) } "." }
                p { a href="/login" { "Log in" } " to open the app, or log in from the app with your address and password." }
            },
        )
        .into_response()
    }
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect::<String>() + ".",
        None => String::new(),
    }
}

// --- log in and out -------------------------------------------------------

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    next: String,
}

#[derive(Deserialize, Default)]
struct NextPage {
    #[serde(default)]
    next: String,
}

/// Where to go after logging in: only an app asking for approval, so the
/// login form cannot be made to send people elsewhere. Nothing that could
/// not go in a `Location` header, either.
fn after_login(next: &str) -> &str {
    if next.starts_with("/oauth/authorize?")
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

fn login_form(name: &str, next: &str, f: Flash) -> Markup {
    page(
        "Log in",
        None,
        html! {
            (flash(&f))
            @if !next.is_empty() {
                p { "Log in to approve the app." }
            }
            form method="post" action="/login" {
                input type="hidden" name="next" value=(next);
                label for="username" { "Address" }
                input type="text" id="username" name="username" value=(name) required
                    autocomplete="username" autocapitalize="none" spellcheck="false";
                label for="password" { "Password" }
                input type="password" id="password" name="password" required autocomplete="current-password";
                button type="submit" { "Log in" }
            }
        },
    )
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
    login_form("", next, Flash::None).into_response()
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
    let addr = client_addr(peer, &headers);
    if !state.limits.allow(&addr) {
        return slow_down();
    }
    let name = match state.config.local_name(&form.username) {
        Ok(name) => name,
        Err(problem) => {
            return login_form(&form.username, &form.next, Flash::Problem(problem)).into_response();
        }
    };
    if state.throttle.login_locked(&name) {
        tracing::warn!(addr = state.config.log_addr(&addr, true), user = ?name.trim(), "web login for a locked name");
        return login_form(
            &form.username,
            &form.next,
            Flash::Problem(capitalize(&AuthError::Locked.to_string())),
        )
        .into_response();
    }
    let account = match state.db.verify(&name, &form.password).await {
        Ok(account) => account,
        Err(AuthError::Internal(e)) => return internal(e),
        Err(e) => {
            if matches!(e, AuthError::BadCredentials) {
                state.throttle.login_failed(&name);
                tracing::warn!(addr = state.config.log_addr(&addr, true), user = ?name.trim(), "failed web login");
            }
            return login_form(
                &form.username,
                &form.next,
                Flash::Problem(capitalize(&e.to_string())),
            )
            .into_response();
        }
    };
    let token = match state
        .db
        .issue_token(account.id, TokenKind::Web, "Browser")
        .await
    {
        Ok(token) => token,
        Err(e) => return internal(e),
    };
    tracing::info!(user = %account.username, addr = state.config.log_addr(&addr, false), "web login");
    (
        jar.add(session_cookie(token)),
        Redirect::to(after_login(&form.next)),
    )
        .into_response()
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
    if let Err(e) = state.db.revoke_token(s.token_id).await {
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
            html! { p role="status" { "You are logged out." } },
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

async fn account_page(state: &AppState, s: &TokenUse, f: Flash) -> Response {
    let devices = match state.db.devices(s.account.id).await {
        Ok(d) => d,
        Err(e) => return internal(e),
    };
    let address = format!("{}@{}", s.account.username, state.config.domain);
    page(
        "Your account",
        Some(s),
        html! {
            (flash(&f))
            p { "Your address is " strong { (address) } "." }
            @if s.account.admin {
                p { "You are an admin of this server. " a href="/admin" { "Manage sign-ups and accounts" } "." }
            }

            h2 { "Open the app" }
            p { "Get a link that logs the Heimdall app in as you, without typing your password. It also comes as a QR code for a phone." }
            form method="post" action="/account/link" {
                (csrf_field(s))
                button type="submit" { "Make a login link" }
            }

            h2 { "Apps and devices" }
            @if devices.is_empty() {
                p { "No app is staying logged in as you." }
            } @else {
                p { "These apps stay logged in as you, including other apps you approved. Log out any you do not recognise, then change your password." }
                ul {
                    @for d in &devices {
                        li {
                            (d.label) ", logged in " (when(d.created_at))
                            @if let Some(used) = d.last_used_at { ", last used " (when(used)) }
                            ". "
                            form class="inline" method="post" action="/account/devices" {
                                (csrf_field(s))
                                input type="hidden" name="device" value=(d.id);
                                button type="submit" { "Log out " (d.label) }
                            }
                        }
                    }
                }
            }

            h2 { "Change password" }
            p { "Changing it logs out every other browser and device." }
            form method="post" action="/account/password" {
                (csrf_field(s))
                input type="text" name="username" value=(address) autocomplete="username" hidden;
                label for="current" { "Current password" }
                input type="password" id="current" name="current" required autocomplete="current-password";
                label for="new" { "New password" }
                input type="password" id="new" name="new" required minlength="8" maxlength="256" autocomplete="new-password";
                label for="confirm" { "New password again" }
                input type="password" id="confirm" name="confirm" required autocomplete="new-password";
                button type="submit" { "Change password" }
            }

            h2 { "Log out" }
            form method="post" action="/logout" {
                (csrf_field(s))
                button type="submit" { "Log out of this browser" }
            }
        },
    )
    .into_response()
}

/// Where clients connect, as in the discovery document.
fn websocket(state: &AppState, headers: &HeaderMap) -> String {
    crate::websocket_url(&state.config, headers)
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
        .db
        .issue_token(s.account.id, TokenKind::Link, "")
        .await
    {
        Ok(token) => token,
        Err(e) => return internal(e),
    };
    let address = format!("{}@{}", s.account.username, state.config.domain);
    let mut link = url::Url::parse("heimdall://login").expect("valid URL");
    link.query_pairs_mut()
        .append_pair("address", &address)
        .append_pair("server", &websocket(&state, &headers))
        .append_pair("token", &token);
    let link = link.to_string();
    let qr = match qrcode::QrCode::new(link.as_bytes()) {
        Ok(code) => {
            let svg = code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(256, 256)
                .build();
            // Drop the XML declaration; the <svg> goes straight into the page.
            let svg = svg
                .find("<svg")
                .map(|i| svg[i..].to_string())
                .unwrap_or_default();
            Some(svg)
        }
        Err(e) => {
            tracing::warn!("QR code: {e}");
            None
        }
    };
    tracing::info!(user = %s.account.username, "made a login link");
    page(
        "Login link",
        Some(&s),
        html! {
            p { "It works once, for the next 10 minutes. Anyone who has it can log in as you, so do not share it." }
            p { a href=(link) { "Open Heimdall and log in as " (address) } }
            @if let Some(svg) = qr {
                figure class="qr" {
                    div role="img" aria-label="QR code of the login link" { (PreEscaped(svg)) }
                    figcaption { "Scan this with a phone that has Heimdall." }
                }
            }
            label for="link" { "The link, to copy" }
            input type="text" id="link" value=(link) readonly;
            p { "The link opens the app if it is installed and has registered heimdall links; the app does that when it first runs." }
            p { a href="/account" { "Back to your account" } }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
struct PasswordForm {
    csrf: String,
    current: String,
    new: String,
    confirm: String,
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
    if !state.limits.allow(&client_addr(peer, &headers)) {
        return slow_down();
    }
    if form.new != form.confirm {
        return account_page(
            &state,
            &s,
            Flash::Problem("The two new passwords are different.".into()),
        )
        .await;
    }
    if state.throttle.login_locked(&s.account.username) {
        let problem = capitalize(&AuthError::Locked.to_string());
        return account_page(&state, &s, Flash::Problem(problem)).await;
    }
    match state.db.verify(&s.account.username, &form.current).await {
        Ok(_) => {}
        Err(AuthError::Internal(e)) => return internal(e),
        Err(AuthError::Busy) => {
            let problem = capitalize(&AuthError::Busy.to_string());
            return account_page(&state, &s, Flash::Problem(problem)).await;
        }
        Err(e) => {
            if matches!(e, AuthError::BadCredentials) {
                state.throttle.login_failed(&s.account.username);
            }
            return account_page(
                &state,
                &s,
                Flash::Problem("Your current password is not right.".into()),
            )
            .await;
        }
    }
    match state.db.set_password(&s.account.username, &form.new).await {
        Ok(_) => {}
        Err(AuthError::Internal(e)) => return internal(e),
        Err(e) => {
            return account_page(&state, &s, Flash::Problem(capitalize(&e.to_string()))).await;
        }
    }
    // Log out everything else, and start a fresh session here.
    if let Err(e) = state.db.revoke_all_tokens(s.account.id).await {
        return internal(e);
    }
    let token = match state
        .db
        .issue_token(s.account.id, TokenKind::Web, "Browser")
        .await
    {
        Ok(token) => token,
        Err(e) => return internal(e),
    };
    let Ok(Some(fresh)) = state.db.use_token(&token, TokenKind::Web).await else {
        return internal(anyhow::anyhow!("new session not found"));
    };
    tracing::info!(user = %s.account.username, "changed password on the web");
    // The app's sessions end too, so a stolen login stops working at once.
    state.hub.lock().kick(
        &s.account.username,
        "your password was changed; log in again",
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
    let f = match state.db.revoke_device(s.account.id, form.device).await {
        Ok(true) => {
            state.hub.lock().kick_device(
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
        Some(s) if s.account.admin => admin_view(&state, &s, Flash::None).await,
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
            html! { p role="alert" { "Only admins of this server can open this page." } },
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
    if !s.account.admin {
        return not_admin(&s);
    }
    let name = form.name.clone();
    let request = match form.action.as_str() {
        "set_signups" => match SignupMode::parse(&form.mode) {
            Some(mode) => AdminRequest::SetSignups { mode },
            None => {
                return admin_view(&state, &s, Flash::Problem("Choose who may sign up.".into()))
                    .await;
            }
        },
        "approve" => AdminRequest::Approve { name },
        "reject" => AdminRequest::Reject { name },
        "disable" => AdminRequest::Disable { name },
        "enable" => AdminRequest::Enable { name },
        "announce" => AdminRequest::Announce { text: form.text },
        "motd" => AdminRequest::SetMotd {
            motd: Some(form.text).filter(|t| !t.trim().is_empty()),
        },
        _ => return admin_view(&state, &s, Flash::Problem("Unknown action.".into())).await,
    };
    let f = match admin::apply(&state, s.account.id, request).await {
        Ok(Some(done)) => {
            admin::broadcast_state(&state).await;
            Flash::Ok(done)
        }
        Ok(None) => Flash::None,
        Err(problem) => Flash::Problem(capitalize(&problem)),
    };
    admin_view(&state, &s, f).await
}

async fn admin_view(state: &AppState, s: &TokenUse, f: Flash) -> Response {
    let (mode, pending, accounts, motd) = match tokio::try_join!(
        state.db.signup_mode(),
        state.db.pending_signups(),
        state.db.account_list(),
        crate::history::current_motd(state)
    ) {
        Ok(all) => all,
        Err(e) => return internal(e),
    };
    let action_form = |action: &'static str, name: &str, label: String| {
        html! {
            form class="inline" method="post" action="/admin" {
                (csrf_field(s))
                input type="hidden" name="action" value=(action);
                input type="hidden" name="name" value=(name);
                button type="submit" { (label) }
            }
        }
    };
    page(
        "Admin",
        Some(s),
        html! {
            (flash(&f))
            p { "Admins decide who gets an account. Everything said, and everyone's contacts and channels, are encrypted on their devices: the server cannot hear or read them, so nobody running it can either. Like other chat servers, it does see who is connected and who talks with whom." }

            h2 { "Sign-ups" }
            p { "Now " (admin::describe(mode)) "." }
            form method="post" action="/admin" {
                (csrf_field(s))
                input type="hidden" name="action" value="set_signups";
                fieldset {
                    legend { "Who may create an account" }
                    @for (value, label) in [("closed", "Only admins"), ("approval", "Anyone, with approval"), ("open", "Anyone")] {
                        input type="radio" id={ "mode-" (value) } name="mode" value=(value) checked[mode.as_str() == value];
                        label for={ "mode-" (value) } { (label) }
                    }
                }
                button type="submit" { "Save" }
            }

            h2 { "Announce" }
            p { "An announcement goes to every user: now to those logged in, and to the others when they next log in, for " (state.config.announcement_days) " days. It comes from the server, so it is not end-to-end encrypted." }
            form method="post" action="/admin" {
                (csrf_field(s))
                input type="hidden" name="action" value="announce";
                label for="announce-text" { "Announcement" }
                textarea id="announce-text" name="text" rows="4" maxlength=(heimdall_proto::MAX_ANNOUNCEMENT_CHARS) required {}
                button type="submit" { "Send to everyone" }
            }

            h2 { "Message of the day" }
            p { "Sent at login: what this server is for, its rules, who runs it. The apps read it when it changes. Leave it empty for none." }
            form method="post" action="/admin" {
                (csrf_field(s))
                input type="hidden" name="action" value="motd";
                label for="motd-text" { "Message of the day" }
                textarea id="motd-text" name="text" rows="6" maxlength=(heimdall_proto::MAX_ANNOUNCEMENT_CHARS) {
                    (motd.unwrap_or_default())
                }
                button type="submit" { "Save" }
            }

            h2 { "Waiting for approval (" (pending.len()) ")" }
            @if pending.is_empty() {
                p { "No requests waiting." }
            }
            @for p in &pending {
                h3 { (p.name) }
                p { "Asked " (when(p.requested_at)) "." }
                @if !p.note.is_empty() {
                    p { "They wrote: " }
                    blockquote { (p.note) }
                }
                (action_form("approve", &p.name, format!("Approve {}", p.name)))
                (action_form("reject", &p.name, format!("Turn {} away", p.name)))
            }

            h2 { "Accounts (" (accounts.len()) ")" }
            ul {
                @for a in &accounts {
                    li {
                        (a.name)
                        @if a.admin { ", admin" }
                        @if a.disabled { ", disabled" }
                        ". "
                        @if a.name != s.account.username {
                            @if a.disabled {
                                (action_form("enable", &a.name, format!("Enable {}", a.name)))
                            } @else {
                                (action_form("disable", &a.name, format!("Disable {}", a.name)))
                            }
                        }
                    }
                }
            }
            p { "Admins are made on the server: heimdall-server user make-admin NAME." }
        },
    )
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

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
        h.insert(
            header::HOST,
            HeaderValue::from_static("heimdall.example.org"),
        );
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!same_site(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://heimdall.example.org"),
        );
        assert!(same_site(&h));
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!same_site(&h));
    }

    #[test]
    fn an_ipv6_host_counts_as_its_64() {
        assert_eq!(
            limit_key("2001:db8:1:2:aaaa::1"),
            limit_key("2001:db8:1:2:bbbb::9")
        );
        assert_ne!(limit_key("2001:db8:1:2::1"), limit_key("2001:db8:1:3::1"));
        assert_eq!(limit_key("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(limit_key("192.0.2.7"), "192.0.2.7");
    }

    #[test]
    fn an_ipv6_site_is_limited_as_a_whole() {
        let limits = Limits::default();
        // Each /64 has its own limit, but the /48 runs out first.
        let allowed = (0..100)
            .filter(|i| limits.allow(&format!("2001:db8:1:{i:x}::1")))
            .count();
        assert_eq!(allowed, 30);
        assert!(limits.allow("2001:db8:2::1"), "another site");
        assert!(site_key("192.0.2.7").is_none());
        assert!(site_key("::ffff:192.0.2.7").is_none());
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
