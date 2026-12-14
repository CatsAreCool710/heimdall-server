//! OAuth 2 for apps that log in for people, in the style of Mastodon: an
//! app registers itself (`POST /api/v1/apps`), sends the person to
//! `/oauth/authorize` to log in and approve it, and trades the code it gets
//! back for a token at `/oauth/token`. The protocol itself is the
//! oxide-auth library's; this module stores its clients, codes and tokens
//! and draws the approval page. It also serves the server's metadata
//! (`/.well-known/oauth-authorization-server`), the account a token is for
//! (`/api/v1/accounts/verify_credentials`) and logging a token out
//! (`/oauth/revoke`).
//!
//! - Two grants: the authorization code grant, with PKCE (S256) always
//!   required, and the device authorization grant (RFC 8628) for apps with
//!   no browser at hand: `/oauth/device` gives them a short code, which the
//!   person approves at `/device` on any device, while the app asks
//!   `/oauth/token` until it is answered. Its messages are the oauth2
//!   crate's types. No refresh tokens: tokens last while they are used.
//! - Scopes ([`SCOPES`]): `read` (the account's address and whether it is
//!   an admin), `talk` (log in to the WebSocket and use conversations),
//!   `admin` (the server's staff tools, for its owners, admins and
//!   moderators) and `account` (for the person's own Hermod apps: the
//!   token is traded, once, for a full device login).
//! - Tokens are device tokens with a scope and an app: the account page
//!   lists them by the app's name and logs them out.
//! - Apps on this computer come back to a loopback address on any port
//!   (RFC 8252, 7.3).
//!
//! Without `account`, none of this reaches conversations: those are
//! end-to-end encrypted, and an app with a token is not one of the
//! person's devices. It cannot be linked as one, nor change the account's
//! keys, devices or encrypted contacts and settings (see `app_may` in
//! hermod-server's crate root).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum_extra::extract::CookieJar;
use chrono::{TimeZone, Utc};
use maud::html;
use oxide_auth::endpoint::{
    OAuthError, OwnerConsent, QueryParameter, Scopes, Solicitation, Template, WebResponse,
};
use oxide_auth::frontends::simple::extensions::{AddonList, Pkce};
use oxide_auth::primitives::grant::{Extensions, Grant, Value};
use oxide_auth::primitives::issuer::{IssuedToken, RefreshedToken, TokenType};
use oxide_auth::primitives::registrar::{
    BoundClient, ClientUrl, ExactUrl, PreGrant, RegisteredUrl, RegistrarError,
};
use oxide_auth::primitives::scope::Scope;
use oxide_auth_async::endpoint::access_token::AccessTokenFlow;
use oxide_auth_async::endpoint::authorization::AuthorizationFlow;
use oxide_auth_async::endpoint::{Endpoint, Extension, OwnerSolicitor};
use oxide_auth_async::primitives::{Authorizer, Issuer, Registrar};
use oxide_auth_axum::{OAuthRequest, OAuthResponse, WebError};
use serde::{Deserialize, Serialize};
use serde_json::json;

use hermod_server::AppState;
use hermod_server::db::{DEVICE_SECONDS, Db, OAuthClient, TokenKind, TokenUse};
use hermod_server::web_api::web_base;

use crate::web::{self, csrf_field, page};

/// What apps may ask for. `account` is for the person's own Hermod apps
/// logging in through the browser: its token is traded, once, for a full
/// device login, as a password login gets (see the server's token login).
pub(crate) const SCOPES: [&str; 4] = ["read", "talk", "admin", "account"];
/// The device code grant's type (RFC 8628, 3.4).
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// How long an app's code lives: long enough to find another device and
/// log in on it, without hurry.
const DEVICE_CODE_SECONDS: i64 = 15 * 60;
/// How often an app waiting for approval may ask, in seconds.
const DEVICE_INTERVAL: i64 = 5;
/// How long an authorization code lives.
const CODE_SECONDS: i64 = 10 * 60;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/api/v1/apps", post(register))
        .route(
            "/api/v1/accounts/verify_credentials",
            get(verify_credentials),
        )
        .route("/oauth/authorize", get(authorize).post(authorize))
        .route("/oauth/token", post(token))
        .route("/oauth/device", post(device_authorization))
        .route("/oauth/revoke", post(revoke))
        .layer(axum::middleware::from_fn(web::security_headers))
}

// --- storage for oxide-auth ------------------------------------------------

/// Clients, codes and tokens, kept in the database.
struct Store<'a> {
    db: &'a Db,
}

fn db_error(e: anyhow::Error) -> RegistrarError {
    tracing::error!("OAuth: {e:#}");
    RegistrarError::PrimitiveError
}

/// Whether `u` is plain http to this computer.
fn loopback_url(u: &url::Url) -> bool {
    u.scheme() == "http"
        && matches!(
            u.host_str(),
            Some("127.0.0.1") | Some("[::1]") | Some("localhost")
        )
}

/// Whether redirect URI `uri` is plain http to this computer.
fn loopback(uri: &str) -> bool {
    url::Url::parse(uri).is_ok_and(|u| loopback_url(&u))
}

/// Whether `given` is the registered redirect URI `registered`. A loopback
/// one may come back on any port (RFC 8252, 7.3).
fn redirect_matches(registered: &str, given: &str) -> bool {
    if registered == given {
        return true;
    }
    let (Ok(r), Ok(g)) = (url::Url::parse(registered), url::Url::parse(given)) else {
        return false;
    };
    loopback_url(&r)
        && loopback_url(&g)
        && r.host_str() == g.host_str()
        && r.path() == g.path()
        && r.query() == g.query()
}

/// The scopes in `requested` (or the app's own if none), if the app may
/// have them all.
fn negotiated(client: &OAuthClient, requested: Option<&str>) -> Option<String> {
    let own: Vec<&str> = client.scopes.split_whitespace().collect();
    let wanted: Vec<&str> = match requested {
        Some(r) if !r.trim().is_empty() => r.split_whitespace().collect(),
        _ => own.clone(),
    };
    let mut wanted: Vec<&str> = wanted.into_iter().filter(|s| !s.is_empty()).collect();
    wanted.sort_unstable();
    wanted.dedup();
    (!wanted.is_empty() && wanted.iter().all(|s| own.contains(s))).then(|| wanted.join(" "))
}

#[async_trait]
impl Registrar for Store<'_> {
    async fn bound_redirect<'a>(
        &self,
        bound: ClientUrl<'a>,
    ) -> Result<BoundClient<'a>, RegistrarError> {
        let client = self
            .db
            .oauth_client(&bound.client_id)
            .await
            .map_err(db_error)?
            .ok_or(RegistrarError::Unspecified)?;
        let uri = match &bound.redirect_uri {
            // With one registered, the app may leave it out.
            None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
            None => return Err(RegistrarError::Unspecified),
            Some(given) => {
                let given = given.as_str();
                if !client
                    .redirect_uris
                    .iter()
                    .any(|r| redirect_matches(r, given))
                {
                    return Err(RegistrarError::Unspecified);
                }
                given.to_string()
            }
        };
        let exact = ExactUrl::new(uri).map_err(|_| RegistrarError::Unspecified)?;
        Ok(BoundClient {
            client_id: bound.client_id,
            redirect_uri: std::borrow::Cow::Owned(RegisteredUrl::Exact(exact)),
        })
    }

    async fn negotiate<'a>(
        &self,
        bound: BoundClient<'a>,
        scope: Option<Scope>,
    ) -> Result<PreGrant, RegistrarError> {
        let client = self
            .db
            .oauth_client(&bound.client_id)
            .await
            .map_err(db_error)?
            .ok_or(RegistrarError::Unspecified)?;
        let requested = scope.map(|s| s.to_string());
        let scopes =
            negotiated(&client, requested.as_deref()).ok_or(RegistrarError::Unspecified)?;
        Ok(PreGrant {
            client_id: bound.client_id.into_owned(),
            redirect_uri: bound.redirect_uri.into_owned(),
            scope: scopes.parse().map_err(|_| RegistrarError::Unspecified)?,
        })
    }

    async fn check(
        &self,
        client_id: &str,
        passphrase: Option<&[u8]>,
    ) -> Result<(), RegistrarError> {
        let client = self
            .db
            .oauth_client(client_id)
            .await
            .map_err(db_error)?
            .ok_or(RegistrarError::Unspecified)?;
        match (client.confidential, passphrase) {
            (false, None) => Ok(()),
            (true, Some(secret)) => match self.db.client_secret_ok(client_id, secret).await {
                Ok(true) => Ok(()),
                Ok(false) => Err(RegistrarError::Unspecified),
                Err(e) => Err(db_error(e)),
            },
            _ => Err(RegistrarError::Unspecified),
        }
    }
}

/// A grant as stored with its code.
#[derive(Serialize, Deserialize)]
struct StoredGrant {
    owner_id: String,
    client_id: String,
    scope: String,
    redirect_uri: String,
    until: i64,
    public: BTreeMap<String, Option<String>>,
    private: BTreeMap<String, Option<String>>,
}

impl StoredGrant {
    fn of(grant: &Grant) -> Self {
        let own = |(k, v): (&str, Option<&str>)| (k.to_string(), v.map(str::to_string));
        StoredGrant {
            owner_id: grant.owner_id.clone(),
            client_id: grant.client_id.clone(),
            scope: grant.scope.to_string(),
            redirect_uri: grant.redirect_uri.to_string(),
            until: grant.until.timestamp(),
            public: grant.extensions.public().map(own).collect(),
            private: grant.extensions.private().map(own).collect(),
        }
    }

    fn grant(self) -> Option<Grant> {
        let mut extensions = Extensions::new();
        for (k, v) in self.public {
            extensions.set_raw(k, Value::public(v));
        }
        for (k, v) in self.private {
            extensions.set_raw(k, Value::private(v));
        }
        Some(Grant {
            owner_id: self.owner_id,
            client_id: self.client_id,
            scope: self.scope.parse().ok()?,
            redirect_uri: self.redirect_uri.parse().ok()?,
            until: Utc.timestamp_opt(self.until, 0).single()?,
            extensions,
        })
    }
}

#[async_trait]
impl Authorizer for Store<'_> {
    async fn authorize(&mut self, mut grant: Grant) -> Result<String, ()> {
        // The approval page leaves admin out for someone who is not an
        // admin, so the grant must too: otherwise making them an admin
        // later would quietly make the app one.
        let owner: i64 = grant.owner_id.parse().map_err(|_| ())?;
        let account = self
            .db
            .account_by_id(owner)
            .await
            .map_err(|e| tracing::error!("reading an OAuth owner: {e:#}"))?
            .ok_or(())?;
        if account.role.is_none() {
            let kept: Vec<&str> = grant.scope.iter().filter(|s| *s != "admin").collect();
            // Nothing left that the person saw and allowed.
            if kept.is_empty() {
                return Err(());
            }
            grant.scope = kept.join(" ").parse().map_err(|_| ())?;
        }
        let code = hermod_server::db::new_secret();
        let json = serde_json::to_string(&StoredGrant::of(&grant)).map_err(|_| ())?;
        let until = grant
            .until
            .timestamp()
            .min(Utc::now().timestamp() + CODE_SECONDS);
        self.db
            .save_code(&code, &json, until)
            .await
            .map_err(|e| tracing::error!("saving an OAuth code: {e:#}"))?;
        Ok(code)
    }

    async fn extract(&mut self, code: &str) -> Result<Option<Grant>, ()> {
        let json = self
            .db
            .take_code(code)
            .await
            .map_err(|e| tracing::error!("reading an OAuth code: {e:#}"))?;
        Ok(json
            .and_then(|j| serde_json::from_str::<StoredGrant>(&j).ok())
            .and_then(StoredGrant::grant))
    }
}

#[async_trait]
impl Issuer for Store<'_> {
    async fn issue(&mut self, grant: Grant) -> Result<IssuedToken, ()> {
        let user_id: i64 = grant.owner_id.parse().map_err(|_| ())?;
        let token = self
            .db
            .issue_app_token(user_id, &grant.client_id, &grant.scope.to_string())
            .await
            .map_err(|e| tracing::error!("issuing an OAuth token: {e:#}"))?
            .ok_or(())?;
        Ok(IssuedToken {
            token,
            refresh: None,
            until: Utc::now() + chrono::Duration::seconds(DEVICE_SECONDS),
            token_type: TokenType::Bearer,
        })
    }

    async fn refresh(&mut self, _: &str, _: Grant) -> Result<RefreshedToken, ()> {
        // Tokens last while used, like device tokens: nothing to refresh.
        Err(())
    }

    async fn recover_token(&mut self, _: &str) -> Result<Option<Grant>, ()> {
        Ok(None)
    }

    async fn recover_refresh(&mut self, _: &str) -> Result<Option<Grant>, ()> {
        Ok(None)
    }
}

// --- the endpoint ------------------------------------------------------------

/// The person's answer on the approval page.
struct Consent {
    session: TokenUse,
    client: Option<OAuthClient>,
    /// The page's own address, for its form.
    action: String,
    /// Whether the form was sent (a POST that passed the CSRF check).
    answered: bool,
}

impl oxide_auth::endpoint::OwnerSolicitor<OAuthRequest> for Consent {
    fn check_consent(
        &mut self,
        req: &mut OAuthRequest,
        solicitation: Solicitation,
    ) -> OwnerConsent<OAuthResponse> {
        let Some(client) = &self.client else {
            return OwnerConsent::Denied;
        };
        if self.answered {
            let allowed = req
                .body()
                .and_then(|b| b.unique_value("decision"))
                .is_some_and(|d| d == "allow");
            return if allowed {
                OwnerConsent::Authorized(self.session.account.id.to_string())
            } else {
                OwnerConsent::Denied
            };
        }
        let scopes: Vec<String> = solicitation
            .pre_grant()
            .scope
            .iter()
            .map(str::to_string)
            .collect();
        let markup = approval_page(&self.session, client, &scopes, &self.action);
        let mut response = OAuthResponse::default();
        match response.ok() {
            Ok(()) => {}
            Err(e) => return OwnerConsent::Error(e),
        }
        match response.content_type("text/html; charset=utf-8") {
            Ok(r) => OwnerConsent::InProgress(r.body(&markup.into_string())),
            Err(e) => OwnerConsent::Error(e),
        }
    }
}

fn describe_scope(scope: &str, admin: bool) -> Option<&'static str> {
    Some(match scope {
        "read" => "See your address and whether you are an Admin.",
        "talk" => {
            "Log in as you to join conversations it has the keys for, and talk and listen in them. It cannot open your conversations, contacts or channels, and cannot change your account's keys or devices."
        }
        "admin" if admin => {
            "Manage this server as one of its staff: reports and channels, and for Admins sign-ups and accounts."
        }
        "account" => {
            "Become one of your devices, as if you had logged in to it with your password: it gets your account's keys, so it can read and send your messages and change your account."
        }
        _ => return None,
    })
}

/// The warning both approval pages give an app asking for `account`.
pub(crate) fn account_warning<'a>(mut scopes: impl Iterator<Item = &'a str>) -> maud::Markup {
    html! {
        @if scopes.any(|s| s == "account") {
            p class="notice problem" {
                "This gives the app everything your password does. Allow it only for a Hermod app you started yourself just now, on a device you trust. If you did not, choose Deny."
            }
        }
    }
}

fn approval_page(
    s: &TokenUse,
    client: &OAuthClient,
    scopes: &[String],
    action: &str,
) -> maud::Markup {
    page(
        &format!("Allow {}", client.name),
        Some(s),
        html! {
            p class="lead" { "The app " strong { (client.name) } " wants to use your account." }
            @if !client.website.is_empty() {
                p { "Website (given by the app): " (client.website) }
            }
            (account_warning(scopes.iter().map(String::as_str)))
            div class="card" {
                h2 { "Permissions" }
                ul {
                    @for scope in scopes {
                        @if let Some(text) = describe_scope(scope, s.account.role.is_some()) {
                            li { (text) }
                        }
                    }
                }
                p class="hint" { "You can log it out at any time on your account page, under Apps and devices." }
                form method="post" action=(action) {
                    (csrf_field(s))
                    div class="actions" {
                        button type="submit" class="primary" name="decision" value="allow" { "Allow " (client.name) }
                        button type="submit" name="decision" value="deny" { "Deny" }
                    }
                }
            }
        },
    )
}

struct Server<'a> {
    store: Store<'a>,
    consent: Option<Consent>,
    addons: AddonList,
}

impl<'a> Server<'a> {
    fn new(db: &'a Db, consent: Option<Consent>) -> Self {
        let mut addons = AddonList::new();
        let pkce = std::sync::Arc::new(Pkce::required());
        addons.push_authorization(pkce.clone());
        addons.push_access_token(pkce);
        Server {
            store: Store { db },
            consent,
            addons,
        }
    }
}

impl Extension for Server<'_> {
    fn authorization(
        &mut self,
    ) -> Option<&mut (dyn oxide_auth_async::endpoint::AuthorizationExtension + Send)> {
        Extension::authorization(&mut self.addons)
    }

    fn access_token(
        &mut self,
    ) -> Option<&mut (dyn oxide_auth_async::endpoint::AccessTokenExtension + Send)> {
        Extension::access_token(&mut self.addons)
    }
}

impl Endpoint<OAuthRequest> for Server<'_> {
    type Error = WebError;

    fn registrar(&self) -> Option<&(dyn Registrar + Sync)> {
        Some(&self.store)
    }

    fn authorizer_mut(&mut self) -> Option<&mut (dyn Authorizer + Send)> {
        Some(&mut self.store)
    }

    fn issuer_mut(&mut self) -> Option<&mut (dyn Issuer + Send)> {
        Some(&mut self.store)
    }

    fn owner_solicitor(&mut self) -> Option<&mut (dyn OwnerSolicitor<OAuthRequest> + Send)> {
        self.consent
            .as_mut()
            .map(|c| c as &mut (dyn OwnerSolicitor<OAuthRequest> + Send))
    }

    fn scopes(&mut self) -> Option<&mut dyn Scopes<OAuthRequest>> {
        None
    }

    fn response(&mut self, _: &mut OAuthRequest, _: Template) -> Result<OAuthResponse, WebError> {
        Ok(OAuthResponse::default())
    }

    fn error(&mut self, err: OAuthError) -> WebError {
        err.into()
    }

    fn web_error(&mut self, err: WebError) -> WebError {
        err
    }

    fn extension(&mut self) -> Option<&mut (dyn oxide_auth_async::endpoint::Extension + Send)> {
        Some(self)
    }
}

// --- handlers ------------------------------------------------------------------

async fn metadata(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = web_base(state.config(), &headers);
    api(axum::Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "app_registration_endpoint": format!("{base}/api/v1/apps"),
        "device_authorization_endpoint": format!("{base}/oauth/device"),
        "scopes_supported": SCOPES,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", DEVICE_GRANT],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
    })))
}

/// An API answer: readable from any web page (it holds no cookies), never
/// cached.
fn api(response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    response.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}

fn api_error(status: StatusCode, error: &str, description: &str) -> Response {
    api((
        status,
        axum::Json(json!({ "error": error, "error_description": description })),
    ))
}

/// An app's registration, as JSON or a form, with Mastodon's field names.
#[derive(Deserialize, Default)]
struct NewApp {
    client_name: String,
    #[serde(default)]
    redirect_uris: Uris,
    #[serde(default)]
    scopes: String,
    #[serde(default)]
    website: String,
    /// `none` for a public app with no secret.
    #[serde(default)]
    token_endpoint_auth_method: String,
}

/// Redirect URIs: Mastodon takes one string (several separated by
/// spaces or lines), RFC 7591 a list.
#[derive(Deserialize)]
#[serde(untagged)]
enum Uris {
    One(String),
    Many(Vec<String>),
}

impl Default for Uris {
    /// None: an app that only logs in with a code (RFC 8628).
    fn default() -> Self {
        Uris::Many(Vec::new())
    }
}

impl Uris {
    fn list(self) -> Vec<String> {
        match self {
            Uris::One(s) => s.split_whitespace().map(str::to_string).collect(),
            Uris::Many(v) => v,
        }
    }
}

/// Whether an app may be sent back to `uri`: HTTPS, HTTP to this
/// computer, or an app's own scheme (`org.example.app:`, RFC 8252), and
/// never with a fragment.
fn redirect_ok(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if url.fragment().is_some() || uri.len() > 500 {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => matches!(
            url.host_str(),
            Some("127.0.0.1") | Some("[::1]") | Some("localhost")
        ),
        "javascript" | "data" | "file" | "vbscript" | "blob" | "about" => false,
        scheme => scheme.contains('.'),
    }
}

fn parse_app(headers: &HeaderMap, body: &[u8]) -> Option<NewApp> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t.starts_with("application/json"));
    if json {
        return serde_json::from_slice(body).ok();
    }
    let mut app = NewApp::default();
    let mut uris = Vec::new();
    for (k, v) in url::form_urlencoded::parse(body) {
        match &*k {
            "client_name" => app.client_name = v.into_owned(),
            "redirect_uris" | "redirect_uris[]" => {
                uris.extend(v.split_whitespace().map(str::to_string))
            }
            "scopes" => app.scopes = v.into_owned(),
            "website" => app.website = v.into_owned(),
            "token_endpoint_auth_method" => app.token_endpoint_auth_method = v.into_owned(),
            _ => {}
        }
    }
    if !uris.is_empty() {
        app.redirect_uris = Uris::Many(uris);
    }
    Some(app)
}

async fn register(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let addr = state.client_addr(peer, &headers);
    if !state.allow_attempt(&addr) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "too many requests; wait a minute",
        );
    }
    let Some(app) = parse_app(&headers, &body) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "send JSON or a form",
        );
    };
    let name = app.client_name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_client_metadata",
            "client_name must be 1 to 100 characters",
        );
    }
    let uris = app.redirect_uris.list();
    if uris.len() > 5 || !uris.iter().all(|u| redirect_ok(u)) {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_redirect_uri",
            "redirect_uris: up to 5 of https URLs, http on 127.0.0.1, or an app scheme with a dot; none for an app that logs in with a code",
        );
    }
    let scopes = if app.scopes.trim().is_empty() {
        "read".to_string()
    } else {
        app.scopes.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    if let Some(bad) = scopes.split(' ').find(|s| !SCOPES.contains(s)) {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_scope",
            &format!("unknown scope {bad}; there are read, talk, admin and account"),
        );
    }
    // `account` makes the app one of the person's devices. Only an app
    // on the person's own computer may ask for it: one with no secret
    // that is sent back to this computer or logs in with a code, as
    // Hermod's apps do. A website cannot.
    let confidential = app.token_endpoint_auth_method != "none";
    if scopes.split(' ').any(|s| s == "account")
        && (confidential || !uris.iter().all(|u| loopback(u)))
    {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_scope",
            "only an app with no secret, sent back to http on 127.0.0.1 or logging in with a code, may ask for account",
        );
    }
    let website = app.website.trim();
    if website.len() > 300 || (!website.is_empty() && !website.starts_with("https://")) {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_client_metadata",
            "website must be an https URL",
        );
    }
    match state
        .db()
        .register_client(name, website, &uris, &scopes, confidential)
        .await
    {
        Ok((client_id, secret)) => {
            tracing::info!(app = ?name, "OAuth app registered");
            api(axum::Json(json!({
                "id": client_id,
                "name": name,
                "website": website,
                "redirect_uri": uris.join("\n"),
                "redirect_uris": uris,
                "scopes": scopes.split(' ').collect::<Vec<_>>(),
                "client_id": client_id,
                "client_secret": secret,
            })))
        }
        Err(e) => {
            tracing::error!("registering an app: {e:#}");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "server error",
            )
        }
    }
}

/// The approval page: GET shows it, POST answers it.
async fn authorize(
    State(state): State<AppState>,
    method: axum::http::Method,
    uri: Uri,
    headers: HeaderMap,
    jar: CookieJar,
    request: OAuthRequest,
) -> Response {
    let action = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/oauth/authorize".into());
    let Some(session) = web::session(&state, &jar).await else {
        return Redirect::to(&web::login_url(&action)).into_response();
    };
    let answered = method == axum::http::Method::POST;
    if answered {
        let csrf = request
            .body()
            .and_then(|b| b.unique_value("csrf"))
            .unwrap_or_default();
        if !web::same_site(&headers) || !web::csrf_ok(&session, &csrf) {
            return web::forbidden();
        }
    }
    let client_id = request
        .query()
        .and_then(|q| q.unique_value("client_id"))
        .map(|c| c.into_owned())
        .unwrap_or_default();
    let client = match state.db().oauth_client(&client_id).await {
        Ok(c) => c,
        Err(e) => return web::internal(e),
    };
    let Some(client) = client else {
        return bad_request("This app is not registered on this server.");
    };
    let consent = Consent {
        session,
        client: Some(client.clone()),
        action,
        answered,
    };
    let server = Server::new(state.db(), Some(consent));
    let result = match AuthorizationFlow::prepare(server) {
        Ok(mut flow) => flow.execute(request).await,
        Err(e) => Err(e),
    };
    let response = match result {
        Ok(r) => r.into_response(),
        Err(e) => {
            tracing::info!("OAuth authorize refused: {e}");
            return bad_request(
                "This app's login request is not valid. Contact the app's developer.",
            );
        }
    };
    let mut response = response_ok(response);
    // The approval form sends the browser on to the app, which a
    // form-action limit would stop.
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    response
}

fn response_ok(response: Response) -> Response {
    if response.status().is_client_error() && !response.headers().contains_key(header::LOCATION) {
        return bad_request("The app's request is not valid.");
    }
    response
}

fn bad_request(text: &str) -> Response {
    web::status_page(StatusCode::BAD_REQUEST, "App request refused", text)
}

async fn token(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    request: OAuthRequest,
) -> Response {
    let addr = state.client_addr(peer, &headers);
    if !state.allow_attempt(&addr) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "too many requests; wait a minute",
        );
    }
    if request
        .body()
        .and_then(|b| b.unique_value("grant_type"))
        .is_some_and(|g| g == DEVICE_GRANT)
    {
        return device_token(&state, &headers, &request).await;
    }
    let server = Server::new(state.db(), None);
    let result = match AccessTokenFlow::prepare(server) {
        Ok(mut flow) => {
            // Mastodon apps send their secret in the form.
            flow.allow_credentials_in_body(true);
            flow.execute(request).await
        }
        Err(e) => Err(e),
    };
    match result {
        Ok(r) => api(r),
        Err(e) => {
            tracing::info!("OAuth token refused: {e}");
            api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "the request is not valid",
            )
        }
    }
}

// --- device authorization (RFC 8628) -------------------------------------

/// A device-grant error, in the standard form.
fn device_error(
    status: StatusCode,
    error: oauth2::DeviceCodeErrorResponseType,
    description: &str,
) -> Response {
    let body = oauth2::StandardErrorResponse::new(error, Some(description.to_string()), None);
    api((status, axum::Json(body)))
}

/// The app asking, checked as at the token endpoint: its id, and its
/// secret if it has one (in the form, or with HTTP Basic).
async fn device_client(
    state: &AppState,
    headers: &HeaderMap,
    form: &BTreeMap<String, String>,
) -> Option<OAuthClient> {
    let (mut client_id, mut secret) = (
        form.get("client_id").cloned().unwrap_or_default(),
        form.get("client_secret").cloned(),
    );
    if let Some((id, pass)) = basic_auth(headers) {
        client_id = id;
        secret = Some(pass);
    }
    let store = Store { db: state.db() };
    store
        .check(&client_id, secret.as_deref().map(str::as_bytes))
        .await
        .ok()?;
    state.db().oauth_client(&client_id).await.ok().flatten()
}

/// RFC 8628, 3.1-3.2: an app asks for a code to show.
async fn device_authorization(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    use oauth2::DeviceCodeErrorResponseType as E;
    if !state.allow_attempt(&state.client_addr(peer, &headers)) {
        return device_error(
            StatusCode::TOO_MANY_REQUESTS,
            E::SlowDown,
            "too many requests; wait a minute",
        );
    }
    let form: BTreeMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let Some(client) = device_client(&state, &headers, &form).await else {
        return device_error(
            StatusCode::UNAUTHORIZED,
            E::Basic(oauth2::basic::BasicErrorResponseType::InvalidClient),
            "unknown app or wrong secret",
        );
    };
    let Some(scopes) = negotiated(&client, form.get("scope").map(String::as_str)) else {
        return device_error(
            StatusCode::BAD_REQUEST,
            E::Basic(oauth2::basic::BasicErrorResponseType::InvalidScope),
            "the app asked for scopes it did not register",
        );
    };
    let (secret, code) = match state
        .db()
        .create_grant(
            hermod_server::db::GrantKind::App,
            Some(&client.client_id),
            &scopes,
            DEVICE_CODE_SECONDS,
        )
        .await
    {
        Ok(made) => made,
        Err(e) => {
            tracing::error!("device grant: {e:#}");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "server error",
            );
        }
    };
    let base = web_base(state.config(), &headers);
    // The response type has no constructor: it is made from its own
    // serialized form, which checks the addresses are URLs.
    let response: Result<oauth2::StandardDeviceAuthorizationResponse, _> =
        serde_json::from_value(json!({
            "device_code": secret,
            "user_code": code,
            "verification_uri": format!("{base}/device"),
            "verification_uri_complete": format!("{base}/device?code={code}"),
            "expires_in": DEVICE_CODE_SECONDS,
            "interval": DEVICE_INTERVAL,
        }));
    match response {
        Ok(response) => {
            tracing::info!(app = ?client.name, "an app asked for a login code");
            api(axum::Json(response))
        }
        Err(e) => {
            tracing::error!("device grant answer: {e}");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "server error",
            )
        }
    }
}

/// RFC 8628, 3.4-3.5: an app holding a device code asks for its token.
async fn device_token(state: &AppState, headers: &HeaderMap, request: &OAuthRequest) -> Response {
    use oauth2::DeviceCodeErrorResponseType as E;
    let body = request.body();
    let form: BTreeMap<String, String> = ["client_id", "client_secret", "device_code"]
        .into_iter()
        .filter_map(|k| {
            body.and_then(|b| b.unique_value(k))
                .map(|v| (k.to_string(), v.into_owned()))
        })
        .collect();
    let Some(client) = device_client(state, headers, &form).await else {
        return device_error(
            StatusCode::UNAUTHORIZED,
            E::Basic(oauth2::basic::BasicErrorResponseType::InvalidClient),
            "unknown app or wrong secret",
        );
    };
    let Some(secret) = form.get("device_code") else {
        return device_error(
            StatusCode::BAD_REQUEST,
            E::Basic(oauth2::basic::BasicErrorResponseType::InvalidRequest),
            "device_code is missing",
        );
    };
    let answer = state
        .db()
        .poll_grant(hermod_server::db::GrantKind::App, secret, DEVICE_INTERVAL)
        .await;
    let pending = |error, text| device_error(StatusCode::BAD_REQUEST, error, text);
    match answer {
        Ok(hermod_server::db::GrantState::Approved {
            user_id,
            client_id,
            scopes,
        }) if client_id.as_deref() == Some(client.client_id.as_str()) => {
            let token = match state
                .db()
                .issue_app_token(user_id, &client.client_id, &scopes)
                .await
            {
                Ok(Some(token)) => token,
                Ok(None) | Err(_) => {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "server error",
                    );
                }
            };
            let mut response = oauth2::StandardTokenResponse::new(
                oauth2::AccessToken::new(token),
                oauth2::basic::BasicTokenType::Bearer,
                oauth2::EmptyExtraTokenFields {},
            );
            response.set_expires_in(Some(&Duration::from_secs(DEVICE_SECONDS as u64)));
            response.set_scopes(Some(
                scopes
                    .split_whitespace()
                    .map(|s| oauth2::Scope::new(s.to_string()))
                    .collect(),
            ));
            tracing::info!(app = ?client.name, "an app logged in with a code");
            api(axum::Json(response))
        }
        Ok(hermod_server::db::GrantState::Waiting) => pending(
            E::AuthorizationPending,
            "waiting for the person to approve the code",
        ),
        Ok(hermod_server::db::GrantState::SlowDown) => {
            pending(E::SlowDown, "asking too often; wait longer between tries")
        }
        Ok(hermod_server::db::GrantState::Denied) => {
            pending(E::AccessDenied, "the person did not approve the app")
        }
        Ok(_) => pending(E::ExpiredToken, "the code expired or was used; start again"),
        Err(e) => {
            tracing::error!("device grant: {e:#}");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "server error",
            )
        }
    }
}

/// What the approval pages say an app may do, for the scopes it gets.
pub(crate) fn shown_scopes(scopes: &str, admin: bool) -> Vec<&'static str> {
    scopes
        .split_whitespace()
        .filter_map(|s| describe_scope(s, admin))
        .collect()
}

/// The scopes an account approving an app gives it: not admin, unless
/// the account is an admin.
pub(crate) fn scopes_for(scopes: &str, admin: bool) -> String {
    scopes
        .split_whitespace()
        .filter(|s| admin || *s != "admin")
        .collect::<Vec<_>>()
        .join(" ")
}

/// RFC 7009: an app gives its token back. Always "done", so nobody learns
/// whether a token existed.
async fn revoke(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let form: BTreeMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let (mut client_id, mut secret) = (
        form.get("client_id").cloned().unwrap_or_default(),
        form.get("client_secret").cloned(),
    );
    if let Some((id, pass)) = basic_auth(&headers) {
        client_id = id;
        secret = Some(pass);
    }
    let Some(token) = form.get("token") else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token is missing",
        );
    };
    let store = Store { db: state.db() };
    if store
        .check(&client_id, secret.as_deref().map(str::as_bytes))
        .await
        .is_err()
    {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "unknown app or wrong secret",
        );
    }
    match state.db().revoke_app_token(&client_id, token).await {
        // Its connections end with it.
        Ok(Some((user_id, token_id))) => {
            state.kick_device(user_id, token_id, "This app was logged out.")
        }
        Ok(None) => {}
        Err(e) => tracing::error!("revoking an OAuth token: {e:#}"),
    }
    api(axum::Json(json!({})))
}

fn basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    use axum_extra::headers::HeaderMapExt;
    use axum_extra::headers::authorization::{Authorization, Basic};
    let Authorization(basic) = headers.typed_get::<Authorization<Basic>>()?;
    // RFC 6749, 2.3.1: the id and secret are form-encoded inside.
    let unescape = |s: &str| {
        url::form_urlencoded::parse(format!("x={s}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    Some((unescape(basic.username()), unescape(basic.password())))
}

/// The account a token is for (scope `read`), with Mastodon's field names
/// where they fit.
async fn verify_credentials(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let unauthorized = || {
        let mut r = api_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "a valid token with scope read is needed",
        );
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer scope=\"read\""),
        );
        r
    };
    use axum_extra::headers::HeaderMapExt;
    use axum_extra::headers::authorization::{Authorization, Bearer};
    let Some(Authorization(bearer)) = headers.typed_get::<Authorization<Bearer>>() else {
        return unauthorized();
    };
    match state
        .db()
        .use_token(bearer.token(), TokenKind::Device)
        .await
    {
        // An app's token tells nothing of a suspended account, as the
        // server takes no login with it.
        Ok(Some(found))
            if found.allows("read")
                && found
                    .account
                    .suspension(hermod_server::history::now())
                    .is_none() =>
        {
            let a = &found.account;
            api(axum::Json(json!({
                "id": a.id.to_string(),
                "username": a.username,
                "acct": a.username,
                "address": format!("{}@{}", a.username, state.config().domain),
                "admin": a.is_admin() && found.allows("admin"),
            })))
        }
        Ok(_) => unauthorized(),
        Err(e) => {
            tracing::error!("checking a bearer token: {e:#}");
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "server error",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris() {
        assert!(!redirect_ok("urn:ietf:wg:oauth:2.0:oob"));
        assert!(redirect_ok("https://app.example.net/callback"));
        assert!(redirect_ok("http://127.0.0.1/callback"));
        assert!(redirect_ok("org.example.app:/callback"));
        assert!(!redirect_ok("http://app.example.net/callback"));
        assert!(!redirect_ok("javascript:alert(1)"));
        assert!(!redirect_ok("https://app.example.net/#frag"));
        assert!(!redirect_ok("myapp:/callback"));
    }

    #[test]
    fn loopback_redirects_may_change_port() {
        assert!(redirect_matches(
            "http://127.0.0.1/cb",
            "http://127.0.0.1:51234/cb"
        ));
        assert!(!redirect_matches(
            "http://127.0.0.1/cb",
            "http://127.0.0.1:51234/other"
        ));
        assert!(!redirect_matches(
            "https://a.example.net/cb",
            "https://a.example.net:8443/cb"
        ));
    }

    #[test]
    fn scopes_are_limited_to_the_app() {
        let client = OAuthClient {
            client_id: "x".into(),
            confidential: false,
            name: "App".into(),
            website: String::new(),
            redirect_uris: vec!["http://127.0.0.1/callback".into()],
            scopes: "read talk".into(),
        };
        assert_eq!(negotiated(&client, None).as_deref(), Some("read talk"));
        assert_eq!(negotiated(&client, Some("talk")).as_deref(), Some("talk"));
        assert_eq!(negotiated(&client, Some("talk admin")), None);
    }
}
