//! The server-to-server API, under `/s2s/1`. Every request is signed;
//! [`Signed`] checks it before a handler sees it.

use axum::Router;
use axum::extract::{FromRequest, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use heimdall_proto::federation::{Ping, Pong, Refusal};
use http::StatusCode;

use super::{Refused, sign};
use crate::AppState;

/// The longest nonce a ping may carry, in bytes.
const MAX_PING_NONCE: usize = 64;

/// The routes, for a server whose federation is on.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/s2s/1/ping", post(ping))
        .route("/s2s/1/keys-changed", post(keys_changed))
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        let body = axum::Json(Refusal {
            reason: self.reason.to_string(),
        });
        match self.retry_after {
            Some(seconds) => (
                self.status,
                [(http::header::RETRY_AFTER, seconds.to_string())],
                body,
            )
                .into_response(),
            None => (self.status, body).into_response(),
        }
    }
}

/// A request from another server whose signature checked out.
pub(crate) struct Signed {
    /// The domain it is from.
    pub(crate) origin: String,
    /// The id of the key it was signed with.
    pub(crate) key: String,
    pub(crate) body: Bytes,
}

impl FromRequest<AppState> for Signed {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Response> {
        let Some(federation) = &state.federation else {
            return Err(StatusCode::NOT_FOUND.into_response());
        };
        let (parts, body) = request.into_parts();
        let body = axum::body::to_bytes(body, federation.max_body())
            .await
            .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE.into_response())?;
        let target = parts
            .uri
            .path_and_query()
            .map_or(parts.uri.path(), |target| target.as_str());
        let received = sign::Received {
            method: &parts.method,
            target,
            headers: &parts.headers,
            body: &body,
        };
        let accepted = federation
            .accept(&received)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Signed {
            origin: accepted.origin,
            key: accepted.key,
            body,
        })
    }
}

impl Signed {
    /// The body as JSON, or a refusal to send back.
    pub(crate) fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, Response> {
        serde_json::from_slice(&self.body).map_err(|_| bad_request("the body could not be read"))
    }
}

/// A request that was signed well but asks for nothing this server can
/// make sense of.
pub(crate) fn bad_request(reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(Refusal {
            reason: reason.to_string(),
        }),
    )
        .into_response()
}

async fn ping(State(state): State<AppState>, signed: Signed) -> Result<axum::Json<Pong>, Response> {
    let ping: Ping = signed.json()?;
    if ping.nonce.len() > MAX_PING_NONCE {
        return Err(bad_request("the nonce is too long"));
    }
    Ok(axum::Json(Pong {
        domain: state.config.domain.clone(),
        server: crate::SERVER_NAME.into(),
        nonce: ping.nonce,
        key: signed.key,
    }))
}

async fn keys_changed(State(state): State<AppState>, signed: Signed) -> StatusCode {
    if let Some(federation) = state.federation.clone() {
        // The answer does not wait for the fetch.
        tokio::spawn(async move { federation.keys_changed(&signed.origin).await });
    }
    StatusCode::NO_CONTENT
}
