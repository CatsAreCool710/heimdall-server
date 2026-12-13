//! What the pages that handle passwords need: the OPAQUE client compiled to
//! WebAssembly and the pages' own script, served from this site with
//! Subresource Integrity, and a Content-Security-Policy that lets exactly
//! those run, on those pages only. Every other page allows no script.
//!
//! Also the JSON steps those scripts call before their forms are sent: the
//! first OPAQUE message of a login, sign-up or password change, answered
//! with the server's. The forms then carry the last messages, never a
//! password.

use std::net::SocketAddr;
use std::sync::LazyLock;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use maud::{Markup, html};
use serde::Deserialize;
use serde_json::json;

use heimdall_server::AppState;
use heimdall_server::accounts::{self, SignupError, SignupField};
use heimdall_server::db::AuthError;

use crate::web::{csrf_ok, icon, same_site, session};

/// The OPAQUE client and its glue, made by `scripts/build-wasm.sh`.
const OPAQUE_JS: &[u8] = include_bytes!("../assets/opaque.js");
const OPAQUE_WASM: &[u8] = include_bytes!("../assets/opaque_bg.wasm");
/// The pages' own script.
const PAGE_JS: &[u8] = include_bytes!("password.js");

/// The policy of the pages that run the scripts: the same as every other
/// page's, plus scripts from this site, WebAssembly, and requests back to
/// this site (for the OPAQUE steps and the `.wasm` file).
pub(crate) const SCRIPT_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// A served file: its bytes, type, address (with its hash, so a new
/// version is never mixed with an old cached one) and SRI hash.
struct Asset {
    bytes: &'static [u8],
    content_type: &'static str,
    url: String,
    integrity: String,
}

impl Asset {
    fn new(path: &str, bytes: &'static [u8], content_type: &'static str) -> Self {
        use base64::Engine;
        use sha2::{Digest, Sha384};
        let hash = Sha384::digest(bytes);
        let integrity = format!(
            "sha384-{}",
            base64::engine::general_purpose::STANDARD.encode(hash)
        );
        let version = hex::encode(&hash[..6]);
        Asset {
            bytes,
            content_type,
            url: format!("{path}?v={version}"),
            integrity,
        }
    }

    fn response(&self) -> Response {
        (
            [
                (header::CONTENT_TYPE, self.content_type),
                (header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            self.bytes,
        )
            .into_response()
    }
}

static GLUE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "/assets/opaque.js",
        OPAQUE_JS,
        "text/javascript; charset=utf-8",
    )
});
static WASM: LazyLock<Asset> =
    LazyLock::new(|| Asset::new("/assets/opaque_bg.wasm", OPAQUE_WASM, "application/wasm"));
static PAGE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "/assets/password.js",
        PAGE_JS,
        "text/javascript; charset=utf-8",
    )
});

pub(crate) async fn glue() -> Response {
    GLUE.response()
}

pub(crate) async fn wasm() -> Response {
    WASM.response()
}

pub(crate) async fn page_script() -> Response {
    PAGE.response()
}

/// The script tags, for the end of a password page's body, and the places
/// the script speaks: a problem (an alert) and what it is doing (a status).
pub(crate) fn scripts() -> Markup {
    html! {
        p id="script-status" class="hint" role="status" {}
        script src=(GLUE.url) integrity=(GLUE.integrity) defer {}
        script src=(PAGE.url) integrity=(PAGE.integrity) defer
            data-wasm=(WASM.url) data-wasm-integrity=(WASM.integrity) {}
    }
}

/// Where the page's script shows a problem: hidden until it has one.
pub(crate) fn script_problem() -> Markup {
    html! {
        p id="script-problem" role="alert" class="notice problem" hidden {
            (icon("!")) span {}
        }
    }
}

/// What a browser that does not run the script is told, on a page that
/// needs it for passwords.
pub(crate) fn needs_script(what: &str, alternative: Markup) -> Markup {
    html! {
        noscript {
            div class="notice problem" role="note" {
                (icon("!"))
                span {
                    (what) " needs JavaScript in this browser: your password is checked here, on your device, and never sent to the server. "
                    (alternative)
                }
            }
        }
    }
}

/// A page that runs the scripts: the page with its own policy.
pub(crate) fn with_scripts(page: Markup) -> Response {
    let mut response = page.into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(SCRIPT_CSP),
    );
    response
}

// --- JSON steps -------------------------------------------------------------

/// What the page's script shows when the server failed.
pub(crate) fn server_problem() -> Response {
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "something went wrong on the server; try again later",
        None,
    )
}

/// A problem for the page's script to show: by `field` if it is about one.
pub(crate) fn problem(status: StatusCode, text: &str, field: Option<&str>) -> Response {
    (
        status,
        Json(json!({ "problem": crate::web::capitalize(text), "field": field })),
    )
        .into_response()
}

/// A form from elsewhere, or from a page too old.
pub(crate) fn refused() -> Response {
    problem(
        StatusCode::FORBIDDEN,
        "this did not come from this site, or the page was too old; reload the page and try again",
        None,
    )
}

fn auth_problem(e: AuthError) -> Response {
    match e {
        AuthError::Internal(e) => {
            tracing::error!("web login: {e:#}");
            server_problem()
        }
        AuthError::TooMany => problem(StatusCode::TOO_MANY_REQUESTS, &e.to_string(), None),
        AuthError::Invalid(text) => problem(StatusCode::BAD_REQUEST, &text, Some("username")),
        e => problem(StatusCode::BAD_REQUEST, &e.to_string(), None),
    }
}

fn bad_message() -> Response {
    problem(
        StatusCode::BAD_REQUEST,
        "the page sent something the server cannot read; reload it and try again",
        None,
    )
}

#[derive(Deserialize)]
pub(crate) struct LoginStart {
    username: String,
    request: String,
}

/// The first step of a password login: the server's OPAQUE answer.
pub(crate) async fn login_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(asked): Json<LoginStart>,
) -> Response {
    if !same_site(&headers) {
        return refused();
    }
    let Some(request) = heimdall_proto::from_b64(&asked.request) else {
        return bad_message();
    };
    let addr = state.client_addr(peer, &headers);
    match state
        .password_login_start(&addr, &asked.username, &request)
        .await
    {
        Ok((id, response)) => Json(json!({
            "id": id,
            "response": heimdall_proto::to_b64(&response),
        }))
        .into_response(),
        Err(e) => auth_problem(e),
    }
}

#[derive(Deserialize)]
pub(crate) struct SignupStart {
    username: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    invite: String,
    request: String,
}

/// The first step of a sign-up: everything is checked, then the server's
/// OPAQUE answer.
pub(crate) async fn signup_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(asked): Json<SignupStart>,
) -> Response {
    if !same_site(&headers) {
        return refused();
    }
    let Some(request) = heimdall_proto::from_b64(&asked.request) else {
        return bad_message();
    };
    let addr = state.client_addr(peer, &headers);
    let signup = accounts::Signup {
        username: &asked.username,
        note: &asked.note,
        invite: Some(asked.invite.as_str()).filter(|c| !c.trim().is_empty()),
    };
    match accounts::signup_start(&state, &addr, &signup, &request).await {
        Ok((id, response)) => Json(json!({
            "id": id,
            "response": heimdall_proto::to_b64(&response),
        }))
        .into_response(),
        Err(e) => signup_problem(e),
    }
}

pub(crate) fn signup_problem(e: SignupError) -> Response {
    match e {
        SignupError::Internal(e) => auth_problem(AuthError::Internal(e)),
        SignupError::TooMany => problem(StatusCode::TOO_MANY_REQUESTS, &e.to_string(), None),
        SignupError::Problem { field, message } => {
            let field = match field {
                Some(SignupField::Username) => Some("username"),
                Some(SignupField::Invite) => Some("invite"),
                None => None,
            };
            problem(StatusCode::BAD_REQUEST, &message, field)
        }
        e => problem(StatusCode::BAD_REQUEST, &e.to_string(), None),
    }
}

#[derive(Deserialize)]
pub(crate) struct ChangeStart {
    csrf: String,
    login: String,
    registration: String,
}

/// The first step of changing the password: the server's answers to the
/// login with the current one and the registration of the new one.
pub(crate) async fn change_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(asked): Json<ChangeStart>,
) -> Response {
    if !same_site(&headers) {
        return refused();
    }
    let Some(s) = session(&state, &jar).await else {
        return problem(
            StatusCode::UNAUTHORIZED,
            "you are logged out; log in again",
            None,
        );
    };
    if !csrf_ok(&s, &asked.csrf) {
        return refused();
    }
    let (Some(login), Some(registration)) = (
        heimdall_proto::from_b64(&asked.login),
        heimdall_proto::from_b64(&asked.registration),
    ) else {
        return bad_message();
    };
    let addr = state.client_addr(peer, &headers);
    match accounts::change_password_start(&state, &addr, &s.account, None, &login, &registration)
        .await
    {
        Ok((id, login, registration)) => Json(json!({
            "id": id,
            "login": heimdall_proto::to_b64(&login),
            "registration": heimdall_proto::to_b64(&registration),
        }))
        .into_response(),
        Err(accounts::PasswordError::Internal(e)) => auth_problem(AuthError::Internal(e)),
        Err(accounts::PasswordError::TooMany) => problem(
            StatusCode::TOO_MANY_REQUESTS,
            &accounts::PasswordError::TooMany.to_string(),
            None,
        ),
        Err(e) => problem(StatusCode::BAD_REQUEST, &e.to_string(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assets_carry_their_hashes() {
        assert!(GLUE.integrity.starts_with("sha384-"));
        assert!(WASM.url.starts_with("/assets/opaque_bg.wasm?v="));
        // The .wasm file is a WebAssembly module.
        assert_eq!(&OPAQUE_WASM[..4], b"\0asm");
        let tags = scripts().into_string();
        assert!(tags.contains(&format!("integrity=\"{}\"", PAGE.integrity)));
        assert!(tags.contains(&format!("data-wasm-integrity=\"{}\"", WASM.integrity)));
    }
}
