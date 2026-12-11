//! Second factors and logins approved elsewhere, all on pages without
//! script:
//! - the authenticator app (TOTP): set up with its secret as text and as a
//!   QR code, confirmed with a code, turned off with a code;
//! - backup codes, made new with a code;
//! - removing a passkey (adding one needs the password page's script);
//! - the second step of a password login, for an account with a second
//!   factor on;
//! - "log in with the app": a code this browser shows, which one of the
//!   person's logged-in apps approves; the way in without JavaScript;
//! - `/device`, where an app's code is approved (OAuth device
//!   authorization, RFC 8628).

use std::net::SocketAddr;

use axum::Form;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use maud::{Markup, PreEscaped, html};
use serde::Deserialize;

use heimdall_server::db::{Account, GrantKind, GrantState, TokenKind, TokenUse};
use heimdall_server::web_api::client_addr;
use heimdall_server::{AppState, CodeError};

use crate::web::{
    Flash, account_page, after_login, capitalize, checked, csrf_field, field, flash, forbidden,
    icon, internal, login_url, page, same_site, session, session_cookie, slow_down,
};

/// How long a browser waits for an app to approve it.
pub(crate) const APP_LOGIN_SECONDS: i64 = 15 * 60;
/// The cookie a browser waiting for approval keeps its secret in.
const WAITING_COOKIE: &str = "__Host-heimdall-waiting";

/// A QR code of `text`, as an SVG for the page.
pub(crate) fn qr_svg(text: &str) -> Option<String> {
    match qrcode::QrCode::new(text.as_bytes()) {
        Ok(code) => {
            let svg = code
                .render::<qrcode::render::svg::Color>()
                .min_dimensions(240, 240)
                .build();
            svg.find("<svg").map(|i| svg[i..].to_string())
        }
        Err(e) => {
            tracing::warn!("QR code: {e}");
            None
        }
    }
}

/// The account page's part about second factors.
pub(crate) async fn account_section(
    state: &AppState,
    s: &TokenUse,
    f: &Flash,
) -> anyhow::Result<Markup> {
    let status = state.db().security_status(s.account.id).await?;
    Ok(html! {
        section class="card" aria-labelledby="security-heading" {
            h2 id="security-heading" { "Login security" }
            p { "A second factor keeps your account safe even if someone learns your password. Both are optional." }

            h3 { "Authenticator app" }
            @if status.totp {
                p { (icon("✓")) " On. Logging in with your password also asks for the 6-digit code from your authenticator app." }
                form method="post" action="/account/totp" {
                    (csrf_field(s))
                    input type="hidden" name="action" value="off";
                    (field(f, "totp-off-code", "Code from the app, or a backup code, to turn it off", None, |described, invalid| html! {
                        input type="text" id="totp-off-code" name="code" required autocomplete="one-time-code"
                            inputmode="text" spellcheck="false" aria-describedby=[described] aria-invalid=[invalid];
                    }))
                    button type="submit" class="danger" { "Turn off the authenticator app" }
                }
            } @else {
                p { "Off. Use an app such as a password manager that makes 6-digit codes (TOTP)." }
                form method="post" action="/account/totp" {
                    (csrf_field(s))
                    input type="hidden" name="action" value="start";
                    button type="submit" class="primary" { "Set up an authenticator app" }
                }
            }

            h3 { "Passkeys" }
            @if status.passkeys.is_empty() {
                p { "None. A passkey logs you in without a password, with your fingerprint, face, screen lock or security key." }
            } @else {
                p { "These passkeys log you in without a password. Logging in with one needs no other code." }
                ul class="rows" {
                    @for p in &status.passkeys {
                        li {
                            span class="what" {
                                strong { (p.name) }
                                span class="muted small" {
                                    ", added " (crate::web::when(p.created_at))
                                    @if let Some(used) = p.last_used_at { ", last used " (crate::web::when(used)) }
                                    ". "
                                }
                            }
                            form class="inline" method="post" action="/account/passkeys/remove" {
                                (csrf_field(s))
                                input type="hidden" name="id" value=(p.id);
                                button type="submit" class="danger compact" { "Remove passkey " (p.name) }
                            }
                        }
                    }
                }
            }
            p { a href="/account/password#passkeys" { "Add a passkey" } " (on the password page, which needs JavaScript)." }

            h3 { "Backup codes" }
            @if status.second_factor() {
                p { "You have " (status.backup_codes_left) " unused backup codes. Each gets you in once if you lose your authenticator app or passkeys." }
                form method="post" action="/account/totp" {
                    (csrf_field(s))
                    input type="hidden" name="action" value="codes";
                    (field(f, "codes-code", "Code from your authenticator app, or a backup code", Some(html! { "New codes replace all the old ones." }), |described, invalid| html! {
                        input type="text" id="codes-code" name="code" required autocomplete="one-time-code"
                            spellcheck="false" aria-describedby=[described] aria-invalid=[invalid];
                    }))
                    button type="submit" { "Make new backup codes" }
                }
            } @else {
                p { "You get backup codes when you turn on a second factor." }
            }
            p { "Approving an app that shows a code? Go to " a href="/device" { "approve an app" } "." }
        }
    })
}

#[derive(Deserialize)]
pub(crate) struct TotpForm {
    csrf: String,
    action: String,
    #[serde(default)]
    code: String,
}

/// The authenticator app and backup codes, from the account page.
pub(crate) async fn totp(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<TotpForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if !state.allow_attempt(&client_addr(peer, &headers)) {
        return slow_down();
    }
    match form.action.as_str() {
        "start" => match state.totp_start(&s.account).await {
            Ok(setup) => totp_setup_page(&s, &setup.secret, &setup.uri, &Flash::None),
            Err(e) if e.to_string().contains("already") => {
                account_page(&state, &s, Flash::Problem(capitalize(&e.to_string()))).await
            }
            Err(e) => internal(e),
        },
        "confirm" => match state.totp_confirm(&s.account, &form.code).await {
            Ok(Ok(codes)) => {
                let done = "The authenticator app is on. Logging in with your password now asks for its code too.";
                match codes {
                    Some(codes) => backup_codes_page(&s, done, &codes),
                    None => account_page(&state, &s, Flash::Ok(done.into())).await,
                }
            }
            Ok(Err(problem)) => {
                // Set up again from the same secret, which is still waiting.
                let f = Flash::Field("totp-code", capitalize(&problem));
                match state.totp_pending(&s.account).await {
                    Ok(Some(setup)) => totp_setup_page(&s, &setup.secret, &setup.uri, &f),
                    Ok(None) => {
                        account_page(&state, &s, Flash::Problem(capitalize(&problem))).await
                    }
                    Err(e) => internal(e),
                }
            }
            Err(e) => internal(e),
        },
        "off" => match state.totp_off(&s.account, &form.code).await {
            Ok(Ok(())) => {
                account_page(
                    &state,
                    &s,
                    Flash::Ok("The authenticator app is off.".into()),
                )
                .await
            }
            Ok(Err(problem)) => {
                account_page(
                    &state,
                    &s,
                    Flash::Field("totp-off-code", capitalize(&problem)),
                )
                .await
            }
            Err(e) => internal(e),
        },
        "codes" => match state.new_backup_codes(&s.account, &form.code).await {
            Ok(Ok(codes)) => backup_codes_page(
                &s,
                "New backup codes made. The old ones no longer work.",
                &codes,
            ),
            Ok(Err(problem)) => {
                account_page(&state, &s, Flash::Field("codes-code", capitalize(&problem))).await
            }
            Err(e) => internal(e),
        },
        _ => account_page(&state, &s, Flash::Problem("Unknown action.".into())).await,
    }
}

fn totp_setup_page(s: &TokenUse, secret: &str, uri: &str, f: &Flash) -> Response {
    let qr = qr_svg(uri);
    page(
        "Set up an authenticator app",
        Some(s),
        html! {
            (flash(f))
            ol class="steps" {
                li {
                    p { "In your authenticator app, add an account and type in this secret (spaces do not matter), choosing a time-based code if asked:" }
                    p class="lead mono" id="totp-secret" { (secret) }
                    @if let Some(svg) = qr {
                        figure class="qr" {
                            div role="img" aria-label="QR code of the same secret" { (PreEscaped(svg)) }
                            figcaption { "Or scan this QR code with the app." }
                        }
                    }
                    div class="field" {
                        label for="totp-uri" { "The secret as a link, for apps that take one" }
                        input type="text" id="totp-uri" class="mono" value=(uri) readonly;
                    }
                }
                li {
                    form method="post" action="/account/totp" {
                        (csrf_field(s))
                        input type="hidden" name="action" value="confirm";
                        (field(f, "totp-code", "Then type the 6-digit code the app shows", None, |described, invalid| html! {
                            input type="text" id="totp-code" name="code" required autocomplete="one-time-code"
                                inputmode="numeric" pattern="[0-9 ]*" spellcheck="false"
                                aria-describedby=[described] aria-invalid=[invalid];
                        }))
                        button type="submit" class="primary" { "Turn on the authenticator app" }
                    }
                }
            }
            p { a href="/account" { "Cancel and go back to your account" } }
        },
    )
    .into_response()
}

fn backup_codes_page(s: &TokenUse, done: &str, codes: &[String]) -> Response {
    page(
        "Your backup codes",
        Some(s),
        html! {
            p role="status" class="notice done" { (icon("✓")) span { (done) } }
            p { "These backup codes get you in if you lose your authenticator app or passkeys. Each works once. Keep them somewhere safe, such as a password manager or on paper: they are not shown again." }
            ol class="codes mono" {
                @for code in codes { li { (code) } }
            }
            p { a href="/account" { "I have kept them; back to your account" } }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct RemoveForm {
    csrf: String,
    id: i64,
}

pub(crate) async fn remove_passkey(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<RemoveForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    let f = match state.db().remove_passkey(s.account.id, form.id).await {
        Ok(true) => {
            tracing::info!(
                user = heimdall_server::who!(&s.account.username),
                "removed a passkey"
            );
            Flash::Ok("Passkey removed. It no longer logs you in.".into())
        }
        Ok(false) => Flash::Problem("That passkey was removed already.".into()),
        Err(e) => return internal(e),
    };
    account_page(&state, &s, f).await
}

// --- the second step of a password login ----------------------------------

/// The page asking for a second-factor code, for the login waiting as
/// `id`.
pub(crate) fn code_page(id: &str, next: &str, totp: bool, passkeys: bool, f: &Flash) -> Response {
    let (label, hint) = if totp {
        (
            "Code from your authenticator app",
            "The 6 digits it shows now. Lost it? Type one of your backup codes instead.",
        )
    } else {
        (
            "Backup code",
            "Your account has a passkey: a password login also needs one of your backup codes.",
        )
    };
    page(
        "Second step",
        None,
        html! {
            (flash(f))
            form class="card" method="post" action="/login/code" {
                input type="hidden" name="id" value=(id);
                input type="hidden" name="next" value=(next);
                (field(f, "code", label, Some(html! { (hint) }), |described, invalid| html! {
                    input type="text" id="code" name="code" required autofocus autocomplete="one-time-code"
                        spellcheck="false" aria-describedby=[described] aria-invalid=[invalid];
                }))
                div class="actions" {
                    button type="submit" class="primary" { "Log in" }
                }
            }
            @if passkeys {
                p { "With your passkey at hand, " a href="/login" { "log in with the passkey" } " instead: it needs no code." }
            }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct CodeForm {
    id: String,
    code: String,
    #[serde(default)]
    next: String,
}

pub(crate) async fn login_code(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<CodeForm>,
) -> Response {
    if !same_site(&headers) {
        return forbidden();
    }
    let addr = client_addr(peer, &headers);
    if !state.allow_attempt(&addr) {
        return slow_down();
    }
    match state.login_code(&addr, &form.id, &form.code).await {
        Ok(account) => logged_in(&state, &addr, jar, &account, &form.next, "web login").await,
        Err(CodeError::Wrong(problem)) => {
            let (totp, passkeys) = match state.second_factor_account(&form.id) {
                Some(account) => match state.db().security_status(account.id).await {
                    Ok(status) => (status.totp, !status.passkeys.is_empty()),
                    Err(e) => return internal(e),
                },
                None => (true, false),
            };
            code_page(
                &form.id,
                &form.next,
                totp,
                passkeys,
                &Flash::Field("code", problem),
            )
        }
        Err(CodeError::Failed(e)) => {
            crate::web::login_form("", &form.next, Flash::Problem(capitalize(&e.to_string())))
        }
    }
}

/// Starts a session for an account that has just logged in, and goes on
/// to `next` (an approval page) or the account page.
pub(crate) async fn logged_in(
    state: &AppState,
    addr: &str,
    jar: CookieJar,
    account: &Account,
    next: &str,
    what: &str,
) -> Response {
    let token = match state
        .db()
        .issue_token(account.id, TokenKind::Web, "Browser")
        .await
    {
        Ok(token) => token,
        Err(e) => return internal(e),
    };
    tracing::info!(
        user = heimdall_server::who!(&account.username),
        addr = state.config().log_addr(addr, false),
        "{what}"
    );
    (
        jar.add(session_cookie(token)),
        Redirect::to(after_login(next)),
    )
        .into_response()
}

// --- logging in with the app ----------------------------------------------

#[derive(Deserialize, Default)]
pub(crate) struct NextForm {
    #[serde(default)]
    next: String,
}

/// "Log in with the app": the way in for a browser without JavaScript, or
/// without the password at hand.
pub(crate) async fn app_login_page(Query(NextForm { next }): Query<NextForm>) -> Response {
    page(
        "Log in with the app",
        None,
        html! {
            p { "If the Heimdall app is logged in as you on another device, it can let this browser in, with no password typed here." }
            ol class="steps" {
                li { "Get a code here." }
                li { "In the app, approve it: in the account menu, choose Approve a browser, or type " code { "account approve" } " and the code." }
                li { "Come back here and continue." }
            }
            form class="card" method="post" action="/login/app" {
                input type="hidden" name="next" value=(next);
                button type="submit" class="primary" { "Get a code" }
            }
            p { a href=(login_url_or_plain(&next)) { "Back to logging in" } }
        },
    )
    .into_response()
}

fn login_url_or_plain(next: &str) -> String {
    let next = after_login(next);
    if next == "/account" {
        "/login".into()
    } else {
        login_url(next)
    }
}

fn waiting_cookie(secret: String) -> Cookie<'static> {
    Cookie::build((WAITING_COOKIE, secret))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Strict)
        .build()
}

/// Makes a code for this browser and shows it.
pub(crate) async fn app_login_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<NextForm>,
) -> Response {
    if !same_site(&headers) {
        return forbidden();
    }
    if !state.allow_attempt(&client_addr(peer, &headers)) {
        return slow_down();
    }
    let (secret, code) = match state
        .db()
        .create_grant(GrantKind::Browser, None, "", APP_LOGIN_SECONDS)
        .await
    {
        Ok(made) => made,
        Err(e) => return internal(e),
    };
    (
        jar.add(waiting_cookie(secret)),
        waiting_page(&code, &form.next, &Flash::None),
    )
        .into_response()
}

fn waiting_page(code: &str, next: &str, f: &Flash) -> Response {
    page(
        "Approve this browser in the app",
        None,
        html! {
            (flash(f))
            p { "Your code:" }
            p class="lead mono user-code" { (code) }
            p { "In the Heimdall app, choose Approve a browser in the account menu and type this code, or in a terminal app type " code { "account approve " (code) } ". The code works for " (APP_LOGIN_SECONDS / 60) " minutes. Only approve it if you are the one logging in here." }
            form class="card" method="post" action="/login/app/continue" {
                input type="hidden" name="next" value=(next);
                input type="hidden" name="code" value=(code);
                button type="submit" class="primary" { "I approved it; continue" }
            }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct ContinueForm {
    #[serde(default)]
    next: String,
    #[serde(default)]
    code: String,
}

/// After approving in the app: in, or why not yet.
pub(crate) async fn app_login_continue(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<ContinueForm>,
) -> Response {
    if !same_site(&headers) {
        return forbidden();
    }
    let addr = client_addr(peer, &headers);
    let Some(secret) = jar.get(WAITING_COOKIE).map(|c| c.value().to_string()) else {
        return start_over(&form.next);
    };
    let answer = match state.db().poll_grant(GrantKind::Browser, &secret, 0).await {
        Ok(answer) => answer,
        Err(e) => return internal(e),
    };
    let gone = Cookie::build((WAITING_COOKIE, "")).path("/").build();
    match answer {
        GrantState::Approved { user_id, .. } => {
            let account = match state.db().account_by_id(user_id).await {
                Ok(Some(account)) if !account.disabled => account,
                Ok(_) => return start_over(&form.next),
                Err(e) => return internal(e),
            };
            if let Err(e) = state.db().record_login(account.id).await {
                return internal(e);
            }
            logged_in(
                &state,
                &addr,
                jar.remove(gone),
                &account,
                &form.next,
                "web login approved by an app",
            )
            .await
        }
        GrantState::Waiting | GrantState::SlowDown => waiting_page(
            &form.code,
            &form.next,
            &Flash::Problem("Not approved yet. Approve the code in the app, then continue.".into()),
        ),
        GrantState::Denied | GrantState::Gone => {
            (jar.remove(gone), start_over(&form.next)).into_response()
        }
    }
}

fn start_over(next: &str) -> Response {
    (
        StatusCode::OK,
        page(
            "Log in with the app",
            None,
            html! {
                p role="alert" class="notice problem" { (icon("!")) span { "That code expired or was used. Get a new one." } }
                form class="card" method="post" action="/login/app" {
                    input type="hidden" name="next" value=(next);
                    button type="submit" class="primary" { "Get a new code" }
                }
            },
        ),
    )
        .into_response()
}

// --- approving an app's code (RFC 8628) -------------------------------------

#[derive(Deserialize, Default)]
pub(crate) struct DeviceQuery {
    #[serde(default)]
    code: String,
}

/// Where an app sends people to approve the code it shows.
pub(crate) async fn device_page(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(DeviceQuery { code }): Query<DeviceQuery>,
) -> Response {
    let here = if code.is_empty() {
        "/device".to_string()
    } else {
        format!(
            "/device?code={}",
            url::form_urlencoded::byte_serialize(code.as_bytes()).collect::<String>()
        )
    };
    let Some(s) = session(&state, &jar).await else {
        return Redirect::to(&login_url(&here)).into_response();
    };
    if code.is_empty() {
        return device_code_form(&s, "", &Flash::None);
    }
    device_confirm(&state, &s, &code).await
}

fn device_code_form(s: &TokenUse, code: &str, f: &Flash) -> Response {
    page(
        "Approve an app",
        Some(s),
        html! {
            (flash(f))
            p { "An app that is logging in shows a code of 8 letters. Type it here to let the app in as you." }
            form class="card" method="get" action="/device" {
                (field(f, "code", "The app's code", Some(html! { "Like BCDF-GHJK. Case and the dash do not matter." }), |described, invalid| html! {
                    input type="text" id="code" name="code" value=(code) required autocomplete="off"
                        autocapitalize="characters" spellcheck="false" maxlength="20"
                        aria-describedby=[described] aria-invalid=[invalid];
                }))
                div class="actions" { button type="submit" class="primary" { "Next" } }
            }
        },
    )
    .into_response()
}

async fn device_confirm(state: &AppState, s: &TokenUse, code: &str) -> Response {
    let grant = match state.db().grant_by_code(GrantKind::App, code).await {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            return device_code_form(
                s,
                code,
                &Flash::Field(
                    "code",
                    "No app is waiting with that code. Check it, or start again in the app: codes last 15 minutes.".into(),
                ),
            );
        }
        Err(e) => return internal(e),
    };
    let app = match &grant.client_id {
        Some(id) => match state.db().oauth_client(id).await {
            Ok(Some(client)) => client.name,
            Ok(None) => "An app".into(),
            Err(e) => return internal(e),
        },
        None => "An app".into(),
    };
    let scopes = crate::oauth::shown_scopes(&grant.scopes, s.account.admin);
    let code = heimdall_server::db::normalize_user_code(code).unwrap_or_default();
    page(
        "Approve an app",
        Some(s),
        html! {
            p class="lead" { strong { (app) } " with the code " span class="mono" { (code) } " wants to log in as you." }
            (crate::oauth::account_warning(grant.scopes.split_whitespace()))
            p { "It will be able to:" }
            ul { @for text in &scopes { li { (text) } } }
            p { "Only approve it if you started this login yourself, on a device of yours." }
            div class="buttons" {
                form class="inline" method="post" action="/device" {
                    (csrf_field(s))
                    input type="hidden" name="code" value=(code);
                    input type="hidden" name="decision" value="approve";
                    button type="submit" class="primary" { "Approve " (app) }
                }
                form class="inline" method="post" action="/device" {
                    (csrf_field(s))
                    input type="hidden" name="code" value=(code);
                    input type="hidden" name="decision" value="deny";
                    button type="submit" class="danger" { "Deny" }
                }
            }
        },
    )
    .into_response()
}

#[derive(Deserialize)]
pub(crate) struct DeviceForm {
    csrf: String,
    code: String,
    decision: String,
}

pub(crate) async fn device_decide(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Form(form): Form<DeviceForm>,
) -> Response {
    let s = match checked(&state, &jar, &headers, &form.csrf).await {
        Ok(s) => s,
        Err(response) => return response,
    };
    if !state.allow_attempt(&client_addr(peer, &headers)) {
        return slow_down();
    }
    let grant = match state.db().grant_by_code(GrantKind::App, &form.code).await {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            return device_code_form(
                &s,
                &form.code,
                &Flash::Field("code", "That code expired or was answered already.".into()),
            );
        }
        Err(e) => return internal(e),
    };
    let approve = form.decision == "approve";
    // An account that is not an admin cannot give an app admin rights.
    let scopes = crate::oauth::scopes_for(&grant.scopes, s.account.admin);
    match state
        .db()
        .decide_grant(grant.id, s.account.id, approve, Some(&scopes))
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return device_code_form(
                &s,
                "",
                &Flash::Problem("That code expired or was answered already.".into()),
            );
        }
        Err(e) => return internal(e),
    }
    tracing::info!(
        user = heimdall_server::who!(&s.account.username),
        approved = approve,
        "answered an app's code"
    );
    let text = if approve {
        "Approved. The app logs in within a few seconds; you can close this page."
    } else {
        "Denied. The app is not logged in."
    };
    page(
        if approve {
            "App approved"
        } else {
            "App denied"
        },
        Some(&s),
        html! {
            p role="status" class="notice done" { (icon("✓")) span { (text) } }
            p { a href="/account" { "Go to your account" } }
        },
    )
    .into_response()
}
