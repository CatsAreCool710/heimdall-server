//! The server-to-server API, under `/s2s/1`. Every request is signed;
//! [`Signed`] checks it before a handler sees it.

use axum::Router;
use axum::extract::{FromRequest, Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use hermod_proto::Reach;
use hermod_proto::federation::{
    AskAnswer, AskQuery, ChannelAnswer, ChannelListAnswer, ChannelListQuery, ChannelQuery,
    DirectoryAnswer, DirectoryQuery, KeyLogAnswer, KeyLogQuery, MAX_DIRECTORY_BATCH, Note, Ping,
    Pong, Refusal, RemoteAccount, refusal,
};
use http::StatusCode;

use super::remote::MAX_ASKED_NAME;
use super::{Refused, sign};
use crate::AppState;

/// The longest nonce a ping may carry, in bytes.
const MAX_PING_NONCE: usize = 64;

/// The routes, for a server whose federation is on.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/s2s/1/ping", post(ping))
        .route("/s2s/1/retirement", post(retirement))
        .route("/s2s/1/pair", post(super::pair::pair))
        .route("/s2s/1/keys-changed", post(keys_changed))
        .route("/s2s/1/directory", post(directory))
        .route("/s2s/1/cutover-member", post(cutover_member))
        .route("/s2s/1/key-log", post(key_log))
        .route("/s2s/1/channel", post(channel))
        .route("/s2s/1/channels", post(channels))
        .route("/s2s/1/ask", post(ask))
        .route("/s2s/1/inbox", post(inbox))
        .route("/s2s/1/report", post(super::reports::report))
        .route("/s2s/1/report/withdraw", post(super::reports::withdraw))
        .route("/s2s/1/deliver", post(super::host::deliver))
        .route("/s2s/1/since", post(super::host::since))
        .route("/s2s/1/wake", post(super::follow::wake))
        .route("/s2s/1/quic-ticket", post(super::voice::ticket))
        .route("/s2s/1/ws", get(super::host::link))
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

async fn cutover_member(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<Option<hermod_proto::federation::CutoverAccount>>, Response> {
    let member: hermod_proto::binding::CutoverMember = signed.json()?;
    let Some(federation) = &state.federation else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_look_up(&signed.origin, signed.new, 1)
        .map_err(IntoResponse::into_response)?;
    state
        .db
        .prior_member(&state.config.domain, &signed.origin, &member)
        .await
        .map(axum::Json)
        .map_err(|e| failed("checking an earlier account", &e))
}

/// A request from another server whose signature checked out.
pub(crate) struct Signed {
    /// The domain it is from.
    pub(crate) origin: String,
    /// The id of the key it was signed with.
    pub(crate) key: String,
    /// The sender is on its first day with this server, and its lower
    /// limits.
    pub(crate) new: bool,
    pub(crate) body: Bytes,
}

impl FromRequest<AppState> for Signed {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Response> {
        Signed::read(request, state, false).await
    }
}

impl Signed {
    /// Checks a request and reads its body. `pairing` is for the one
    /// request that a server not on the allow list may send
    /// ([`super::Federation::accept_pairing`]).
    pub(crate) async fn read(
        request: Request,
        state: &AppState,
        pairing: bool,
    ) -> Result<Signed, Response> {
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
        let accepted = if pairing {
            federation.accept_pairing(&received).await
        } else {
            federation.accept(&received).await
        }
        .map_err(IntoResponse::into_response)?;
        Ok(Signed {
            origin: accepted.origin,
            key: accepted.key,
            new: accepted.new,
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

async fn retirement(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<hermod_proto::record::Signed<hermod_proto::retirement::Answer>>, Response> {
    let query = signed.json()?;
    state
        .retirement(query, true)
        .await
        .map(axum::Json)
        .map_err(|_| bad_request("could not check channel retirement"))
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

/// Something went wrong here, not with the request.
pub(crate) fn failed(what: &str, e: &anyhow::Error) -> Response {
    tracing::error!("{what}: {e:#}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// What this server publishes of the accounts asked about: for each
/// name, what its own people get from the directory.
async fn directory(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<DirectoryAnswer>, Response> {
    let query: DirectoryQuery = signed.json()?;
    if query.names.is_empty() || query.names.len() > MAX_DIRECTORY_BATCH {
        return Err(bad_request("ask about 1 to 32 names"));
    }
    let Some(federation) = &state.federation else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_look_up(&signed.origin, signed.new, query.names.len())
        .map_err(IntoResponse::into_response)?;
    let mut entries = Vec::with_capacity(query.names.len());
    for name in query.names {
        let found = if name.len() <= MAX_ASKED_NAME {
            // Nothing of an account that is local to this server.
            state.db.directory_for_remote(&name).await
        } else {
            Ok(None)
        }
        .map_err(|e| failed("a directory lookup for another server", &e))?;
        entries.push(match found {
            Some(entry) => {
                // With the log's first entry always: the answer is kept,
                // and handed to devices that kept no head of the log.
                let log = state
                    .key_log
                    .proof(
                        &entry.name,
                        &entry.identity,
                        entry.device_list.as_ref(),
                        query.log_size,
                        true,
                    )
                    .await
                    .map_err(|e| failed("a directory lookup for another server", &e))?
                    .map(Box::new);
                RemoteAccount {
                    name: entry.name,
                    identity: Some(entry.identity),
                    devices: entry.devices,
                    device_list: entry.device_list,
                    profile: entry.profile,
                    bot: entry.bot,
                    log,
                }
            }
            None => {
                // The same work as for an account that is there, so how
                // long the answer takes does not say which names exist.
                let _ = state.db.device_certs(0).await;
                let name: String = name.trim().chars().take(MAX_ASKED_NAME).collect();
                RemoteAccount {
                    name,
                    identity: None,
                    devices: Vec::new(),
                    device_list: None,
                    profile: None,
                    bot: false,
                    log: None,
                }
            }
        });
    }
    Ok(axum::Json(DirectoryAnswer { entries }))
}

/// This server's key log's newest head and a consistency proof from each
/// size asked to it: for another server's people, who were shown heads of
/// this log and compare them.
async fn key_log(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<KeyLogAnswer>, Response> {
    let query: KeyLogQuery = signed.json()?;
    if query.sizes.is_empty() || query.sizes.len() > 2 {
        return Err(bad_request("ask about 1 or 2 sizes"));
    }
    let Some(federation) = &state.federation else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_look_up(&signed.origin, signed.new, 1)
        .map_err(IntoResponse::into_response)?;
    let (head, proofs) = state
        .key_log
        .consistency(&query.sizes)
        .await
        .map_err(|e| failed("a key log question from another server", &e))?;
    Ok(axum::Json(KeyLogAnswer { head, proofs }))
}

/// Whether this server has a public channel by the name asked.
async fn channel(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<ChannelAnswer>, Response> {
    let query: ChannelQuery = signed.json()?;
    let Some(federation) = &state.federation else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_look_up(&signed.origin, signed.new, 1)
        .map_err(IntoResponse::into_response)?;
    let failed = |e: anyhow::Error| failed("a channel lookup for another server", &e);
    let mut name = if query.name.len() <= MAX_ASKED_NAME {
        state
            .db
            .find_channel(&query.name, &state.config.domain, Some(Reach::Federated))
            .await
            .map_err(failed)?
            .map(|(name, _)| name)
    } else {
        None
    };
    // No public channel of the name: an invite-only one may be on the
    // public list by it.
    // What follows is looked up for a name that nothing has, too: a
    // channel on this server only is answered as no channel, and the
    // answer is to take as long for the one as for the other.
    let room_of_name =
        || hermod_proto::channel_room_id(&query.name, &state.config.domain, Reach::Federated);
    let mut listed = None;
    if name.is_none() && query.name.len() <= MAX_ASKED_NAME {
        let found = state
            .db
            .listed_room(&query.name, &state.config.domain)
            .await
            .map_err(failed)?;
        let room = found.as_ref().map_or_else(room_of_name, |(r, _)| r.clone());
        let suspended = state.db.channel_suspended(&room).await.map_err(failed)?;
        if let Some((room, spelled)) = found
            && !suspended
        {
            name = Some(spelled);
            listed = Some(room);
        }
    }
    let invite_only = listed.is_some();
    // A channel that does not take people from the asking server is
    // answered as no channel: by its staff's signed rules, or by the
    // operator's list. So is one that lives on this server only.
    if query.name.len() <= MAX_ASKED_NAME {
        let room = listed.unwrap_or_else(room_of_name);
        let ruled_out = state
            .db
            .channel_by_room(&room)
            .await
            .map_err(failed)?
            .and_then(|(_, channel)| channel)
            .and_then(|c| crate::rooms::server_rules(&c, &room))
            .is_some_and(|rules| !rules.takes_server(&signed.origin));
        let takes = state
            .db
            .channel_takes(&room, &signed.origin)
            .await
            .map_err(failed)?;
        if ruled_out || !takes {
            name = None;
        }
    }
    Ok(axum::Json(ChannelAnswer {
        invite_only: invite_only && name.is_some(),
        name,
    }))
}

/// This server's public list, as the asking server may see it.
async fn channels(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<ChannelListAnswer>, Response> {
    let _: ChannelListQuery = signed.json()?;
    let Some(federation) = &state.federation else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_look_up(&signed.origin, signed.new, 1)
        .map_err(IntoResponse::into_response)?;
    let (channels, more) = crate::rooms::public_list_for(&state, Some(&signed.origin))
        .await
        .map_err(|e| failed("the public list for another server", &e))?;
    Ok(axum::Json(ChannelListAnswer { channels, more }))
}

/// Takes a request from one of the sender's accounts to join a listed
/// invite-only channel of this server. It counts as a note that account
/// leaves, for the limits.
async fn ask(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<AskAnswer>, Response> {
    let query: AskQuery = signed.json()?;
    // A server speaks only for its own accounts.
    let Some(sender) = hermod_proto::account_of_server(&query.from, &signed.origin) else {
        return Err(bad_request("the asker is not an account of yours"));
    };
    let Some(federation) = &state.federation else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_leave_note(&signed.origin, signed.new, &sender)
        .map_err(IntoResponse::into_response)?;
    let result = if query.name.len() > MAX_ASKED_NAME {
        hermod_proto::AskResult::NotListed
    // An account the operator cut off is answered like anyone, and the
    // request is dropped.
    } else if federation.blocks_account(&sender) {
        hermod_proto::AskResult::Sent
    } else {
        // As the asker's server spells the name.
        let (name, _) = hermod_proto::split_address(&query.from);
        let from = format!("{name}@{}", signed.origin);
        crate::rooms::ask_here(
            &state,
            &from,
            None,
            Some(&signed.origin),
            &query.name,
            &query.token,
        )
        .await
        .map_err(|e| failed("a request to join from another server", &e))?
    };
    Ok(axum::Json(AskAnswer { result }))
}

/// Leaves a sealed note from one of the sender's accounts in the inbox of
/// one of this server's.
async fn inbox(
    State(state): State<AppState>,
    signed: Signed,
) -> Result<axum::Json<serde_json::Value>, Response> {
    let note: Note = signed.json()?;
    // Every inbox note is padded to one size.
    if note.data.len() != hermod_proto::MAX_NOTE {
        return Err(bad_request("the note is not the size every note is"));
    }
    // A server speaks only for its own accounts.
    let Some(sender) = hermod_proto::account_of_server(&note.from, &signed.origin) else {
        return Err(bad_request("the sender is not an account of yours"));
    };
    let Some(federation) = &state.federation else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    federation
        .may_leave_note(&signed.origin, signed.new, &sender)
        .map_err(IntoResponse::into_response)?;
    let no_inbox = || {
        (
            StatusCode::NOT_FOUND,
            axum::Json(Refusal {
                reason: refusal::NO_SUCH_INBOX.to_string(),
            }),
        )
            .into_response()
    };
    let failed = |e: anyhow::Error| failed("a note from another server", &e);
    if note.to.len() > MAX_ASKED_NAME {
        return Err(no_inbox());
    }
    // An account that is local to this server has no inbox here for
    // another server, as a name no account has.
    let Some(user_id) = state
        .db
        .remote_inbox_owner(&note.to)
        .await
        .map_err(failed)?
    else {
        return Err(no_inbox());
    };
    let done = axum::Json(serde_json::json!({}));
    // Dropped, and answered like one that was left: whoever is blocked is
    // not told.
    if federation.blocks_account(&sender)
        || state.db.blocks(user_id, &sender).await.map_err(failed)?
    {
        return Ok(done);
    }
    let Some(item) = state
        .db
        .deliver_to(user_id, &note.data, Some(&signed.origin))
        .await
        .map_err(failed)?
    else {
        return Err(no_inbox());
    };
    crate::rooms::note_left(&state, user_id, item);
    Ok(done)
}
