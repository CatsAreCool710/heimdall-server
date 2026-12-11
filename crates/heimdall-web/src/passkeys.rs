//! Passkeys, with webauthn-rs: adding one to an account (on the password
//! page, which runs a script, as WebAuthn needs one), and logging in with
//! one alone, without a name or password (a discoverable credential).
//!
//! A passkey proves both something you have and, as webauthn-rs requires
//! user verification, something you know or are: a login with one needs no
//! second factor. The server keeps each passkey's public key (webauthn-rs's
//! JSON for it); a ceremony under way is kept in memory for a few minutes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::json;
use webauthn_rs::prelude::*;

use heimdall_server::AppState;
use heimdall_server::db::{Account, StoredPasskey, TokenKind};
use heimdall_server::web_api::{client_addr, web_base};

use crate::password::problem;
use crate::web::{after_login, csrf_ok, same_site, session, session_cookie};

/// How long a ceremony may take: the person may have to find a phone.
const CEREMONY: Duration = Duration::from_secs(5 * 60);
/// At most this many under way at once, so they cannot fill memory.
const MAX_CEREMONIES: usize = 10_000;

enum Ceremony {
    Register {
        user_id: i64,
        state: PasskeyRegistration,
    },
    Login {
        state: DiscoverableAuthentication,
    },
}

static CEREMONIES: LazyLock<Mutex<HashMap<String, (Instant, Ceremony)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn keep(ceremony: Ceremony) -> Option<String> {
    let mut all = CEREMONIES.lock();
    if all.len() >= MAX_CEREMONIES {
        all.retain(|_, (at, _)| at.elapsed() < CEREMONY);
        if all.len() >= MAX_CEREMONIES {
            return None;
        }
    }
    let mut id = [0u8; 18];
    getrandom::fill(&mut id).ok()?;
    let id = heimdall_proto::to_b64(&id);
    all.insert(id.clone(), (Instant::now(), ceremony));
    Some(id)
}

fn take(id: &str) -> Option<Ceremony> {
    let (at, ceremony) = CEREMONIES.lock().remove(id)?;
    (at.elapsed() < CEREMONY).then_some(ceremony)
}

/// The relying party: this site, as the browser sees it.
pub(crate) fn relying_party(base: &str, domain: &str) -> Result<Webauthn, String> {
    let origin = Url::parse(base).map_err(|e| e.to_string())?;
    let host = origin
        .host_str()
        .ok_or("the site has no host name")?
        .to_string();
    WebauthnBuilder::new(&host, &origin)
        .and_then(|b| b.rp_name(&format!("Heimdall {domain}")).build())
        .map_err(|e| format!("passkeys cannot work at {base}: {e}"))
}

fn webauthn(state: &AppState, headers: &HeaderMap) -> Result<Webauthn, Response> {
    relying_party(&web_base(state.config(), headers), &state.config().domain).map_err(|e| {
        tracing::warn!("{e}");
        problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "passkeys do not work at this address of the server; use its main address",
            None,
        )
    })
}

fn server_error(e: impl std::fmt::Display) -> Response {
    tracing::error!("passkeys: {e}");
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "something went wrong on the server; try again later",
        None,
    )
}

fn refused() -> Response {
    problem(
        StatusCode::FORBIDDEN,
        "this did not come from this site, or the page was too old; reload the page and try again",
        None,
    )
}

fn stored(p: &StoredPasskey) -> Option<Passkey> {
    serde_json::from_str(&p.data).ok()
}

// --- adding one -------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct Csrf {
    csrf: String,
}

/// Starts adding a passkey to the logged-in account: the options for the
/// browser's `navigator.credentials.create`.
pub(crate) async fn add_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(asked): Json<Csrf>,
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
    let rp = match webauthn(&state, &headers) {
        Ok(rp) => rp,
        Err(response) => return response,
    };
    let (user_id, existing) = match tokio::try_join!(
        state.db().webauthn_id(s.account.id),
        state.db().passkeys(s.account.id)
    ) {
        Ok(found) => found,
        Err(e) => return server_error(format!("{e:#}")),
    };
    let Ok(user_id) = Uuid::parse_str(&user_id) else {
        return server_error("a stored passkey id is not a UUID");
    };
    let exclude: Vec<CredentialID> = existing
        .iter()
        .filter_map(stored)
        .map(|p| p.cred_id().clone())
        .collect();
    let address = format!("{}@{}", s.account.username, state.config().domain);
    let (options, ceremony) = match rp.start_passkey_registration(
        user_id,
        &address,
        &s.account.username,
        Some(exclude).filter(|e| !e.is_empty()),
    ) {
        Ok(started) => started,
        Err(e) => return server_error(e),
    };
    let Some(id) = keep(Ceremony::Register {
        user_id: s.account.id,
        state: ceremony,
    }) else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "the server is busy; try again in a minute",
            None,
        );
    };
    Json(json!({ "id": id, "options": options })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct AddFinish {
    csrf: String,
    id: String,
    #[serde(default)]
    name: String,
    credential: RegisterPublicKeyCredential,
}

/// Finishes adding a passkey. The first second factor of an account
/// brings backup codes, shown once.
pub(crate) async fn add_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(asked): Json<AddFinish>,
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
    let rp = match webauthn(&state, &headers) {
        Ok(rp) => rp,
        Err(response) => return response,
    };
    let Some(Ceremony::Register {
        user_id,
        state: ceremony,
    }) = take(&asked.id)
    else {
        return problem(
            StatusCode::BAD_REQUEST,
            "that took too long; try again",
            None,
        );
    };
    if user_id != s.account.id {
        return refused();
    }
    let passkey = match rp.finish_passkey_registration(&asked.credential, &ceremony) {
        Ok(passkey) => passkey,
        Err(e) => {
            tracing::info!("passkey not added: {e}");
            tracing::debug!(user = %s.account.username, "passkey not added: {e}");
            return problem(
                StatusCode::BAD_REQUEST,
                "the passkey could not be checked; try again, or with another passkey",
                None,
            );
        }
    };
    match add(&state, &s.account, &asked.name, &passkey).await {
        Ok(Some(codes)) => Json(json!({
            "message": "Passkey added. You can log in with it now. These backup codes get you in if you lose your passkeys: keep them somewhere safe. Each works once; they are not shown again.",
            "backup_codes": codes,
        }))
        .into_response(),
        Ok(None) => Json(json!({
            "message": "Passkey added. You can log in with it now.",
            "backup_codes": [],
        }))
        .into_response(),
        Err(e) => server_error(format!("{e:#}")),
    }
}

/// Keeps a checked passkey for the account; backup codes if they are new.
pub(crate) async fn add(
    state: &AppState,
    account: &Account,
    name: &str,
    passkey: &Passkey,
) -> anyhow::Result<Option<Vec<String>>> {
    let data = serde_json::to_string(passkey)?;
    if !state
        .db()
        .add_passkey(account.id, name, passkey.cred_id(), &data)
        .await?
    {
        anyhow::bail!("that passkey is added already");
    }
    tracing::info!("added a passkey");
    tracing::debug!(user = %account.username, "added a passkey");
    if state.db().has_backup_codes(account.id).await? {
        return Ok(None);
    }
    Ok(Some(state.db().new_backup_codes(account.id).await?))
}

// --- logging in with one ----------------------------------------------------

/// Starts a login with a passkey alone: options for the browser's
/// `navigator.credentials.get`, which lets the person pick any passkey
/// they have for this site.
pub(crate) async fn login_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !same_site(&headers) {
        return refused();
    }
    if !state.allow_attempt(&client_addr(peer, &headers)) {
        return problem(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; wait a minute and try again",
            None,
        );
    }
    let rp = match webauthn(&state, &headers) {
        Ok(rp) => rp,
        Err(response) => return response,
    };
    let (options, ceremony) = match rp.start_discoverable_authentication() {
        Ok(started) => started,
        Err(e) => return server_error(e),
    };
    let Some(id) = keep(Ceremony::Login { state: ceremony }) else {
        return problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "the server is busy; try again in a minute",
            None,
        );
    };
    Json(json!({ "id": id, "options": options })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct LoginFinish {
    id: String,
    credential: PublicKeyCredential,
    #[serde(default)]
    next: String,
}

/// Finishes a passkey login: a session, and where to go.
pub(crate) async fn login_finish(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(asked): Json<LoginFinish>,
) -> Response {
    if !same_site(&headers) {
        return refused();
    }
    let rp = match webauthn(&state, &headers) {
        Ok(rp) => rp,
        Err(response) => return response,
    };
    let Some(Ceremony::Login { state: ceremony }) = take(&asked.id) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "that took too long; try again",
            None,
        );
    };
    let addr = client_addr(peer, &headers);
    let account = match check_login(&state, &rp, ceremony, &asked.credential).await {
        Ok(account) => account,
        Err(Some(text)) => {
            tracing::warn!(
                addr = state.config().log_addr(&addr, true),
                "failed passkey login"
            );
            return problem(StatusCode::BAD_REQUEST, &text, None);
        }
        Err(None) => return server_error("checking a passkey login"),
    };
    if account.disabled {
        return problem(
            StatusCode::FORBIDDEN,
            &heimdall_server::db::AuthError::Disabled.to_string(),
            None,
        );
    }
    let token = match state
        .db()
        .issue_token(account.id, TokenKind::Web, "Browser")
        .await
    {
        Ok(token) => token,
        Err(e) => return server_error(format!("{e:#}")),
    };
    if let Err(e) = state.db().record_login(account.id).await {
        return server_error(format!("{e:#}"));
    }
    tracing::info!(
        addr = state.config().log_addr(&addr, false),
        "web login with a passkey"
    );
    tracing::debug!(user = %account.username, addr = state.config().log_addr(&addr, false), "web login with a passkey");
    (
        jar.add(session_cookie(token)),
        Json(json!({ "redirect": after_login(&asked.next) })),
    )
        .into_response()
}

/// The account a passkey login is for, if the passkey checks out: `Err`
/// with what to say if not, or `Err(None)` for a server problem.
pub(crate) async fn check_login(
    state: &AppState,
    rp: &Webauthn,
    ceremony: DiscoverableAuthentication,
    credential: &PublicKeyCredential,
) -> Result<Account, Option<String>> {
    let unknown = || {
        Some(
            "that passkey is not one of this server's; add it on your account page first"
                .to_string(),
        )
    };
    let Ok((user_id, cred_id)) = rp.identify_discoverable_authentication(credential) else {
        return Err(unknown());
    };
    let db = state.db();
    let account = db
        .account_by_webauthn_id(&user_id.to_string())
        .await
        .map_err(|_| None)?
        .ok_or_else(unknown)?;
    let found = db
        .passkey_by_cred(cred_id)
        .await
        .map_err(|_| None)?
        .filter(|p| p.user_id == account.id)
        .ok_or_else(unknown)?;
    let mut passkey = stored(&found).ok_or(None)?;
    let result = rp
        .finish_discoverable_authentication_v2(credential, ceremony, &passkey)
        .map_err(|_| Some("the passkey could not be checked; try again".to_string()))?;
    passkey.update_credential(&result);
    let data = serde_json::to_string(&passkey).map_err(|_| None)?;
    db.passkey_used(found.id, &data).await.map_err(|_| None)?;
    Ok(account)
}
