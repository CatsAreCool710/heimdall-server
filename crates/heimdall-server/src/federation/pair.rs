//! Pairing: two servers put each other on their allow lists with a
//! ticket that an owner of one of them made, so that neither operator
//! edits a list by hand. `docs/federation.md` in the protocol
//! repository has the rules.
//!
//! The ticket is kept as join tickets are: by its hash, with its end
//! and its one use. It is never logged, and neither is a request that
//! carries it.

use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use heimdall_proto::federation::{
    MOST_PAIR_TICKET_SECONDS, PAIR_TICKET_SECONDS, PairAnswer, PairRequest, PairingTicket, Refusal,
    refusal,
};
use heimdall_proto::{JoinTicket, MOST_JOIN_TICKETS, TicketRefusal};
use http::StatusCode;

use super::routes::{Signed, bad_request};
use super::{Federation, SendError};
use crate::AppState;
use crate::db::{Db, PAIR_SCOPE};

/// What the audit record says was done.
pub mod did {
    pub const TICKET_MADE: &str = "made a pairing ticket for";
    pub const TICKET_REVOKED: &str = "revoked a pairing ticket for";
    pub const PAIRED: &str = "paired this server with";
}

/// The longest nonce a pairing request may carry, in bytes.
const MAX_NONCE: usize = 64;

/// Keeps a pairing ticket for the server of `domain` by its `hash`,
/// made by `by` (an owner's address, or the operator). It lasts
/// `expires_in` seconds, or [`PAIR_TICKET_SECONDS`], and pairs one
/// server. Gives its number and when it ends, or what to tell whoever
/// asked.
pub async fn keep_ticket(
    db: &Db,
    domain: &str,
    by: &str,
    hash: &[u8],
    expires_in: Option<u32>,
) -> anyhow::Result<Result<(u64, i64), String>> {
    let seconds = expires_in.unwrap_or(PAIR_TICKET_SECONDS);
    if hash.len() != 32 {
        return Ok(Err("That pairing ticket cannot be made.".into()));
    }
    if !(60..=MOST_PAIR_TICKET_SECONDS).contains(&seconds) {
        return Ok(Err(
            "A pairing ticket lasts at least 1 minute and at most 24 hours.".into(),
        ));
    }
    let expires_at = crate::history::now() + i64::from(seconds);
    let made = db
        .create_ticket(PAIR_SCOPE, hash, by, None, Some(expires_at), Some(1))
        .await?;
    let Some(id) = made else {
        return Ok(Err(format!(
            "This server has {MOST_JOIN_TICKETS} open pairing tickets, the most it can have. Revoke one first."
        )));
    };
    db.audit(by, did::TICKET_MADE, domain, None, &format!("number {id}"))
        .await?;
    Ok(Ok((id, expires_at)))
}

/// Makes a pairing ticket for the server of `domain`, for the command
/// line: the ticket, its number and when it ends. The ticket is shown
/// once; only its hash is kept.
pub async fn make_ticket(
    db: &Db,
    domain: &str,
    by: &str,
    expires_in: Option<u32>,
) -> anyhow::Result<Result<(PairingTicket, u64, i64), String>> {
    let ticket = JoinTicket::random();
    Ok(keep_ticket(db, domain, by, &ticket.hash(), expires_in)
        .await?
        .map(|(id, expires_at)| {
            (
                PairingTicket {
                    domain: domain.to_string(),
                    ticket,
                },
                id,
                expires_at,
            )
        }))
}

/// Pairs this server with the one that made `ticket`: asks it, checks
/// its signed answer, and only then puts it on this server's allow
/// list and notes the pairing for `by`.
pub async fn pair_with(
    db: &Db,
    federation: &Federation,
    ticket: &PairingTicket,
    by: &str,
) -> anyhow::Result<Result<(), SendError>> {
    if let Err(why) = federation.pair(ticket).await {
        return Ok(Err(why));
    }
    if !db.allow_unless_blocked(&ticket.domain).await? {
        return Ok(Err(SendError::NotAllowed(ticket.domain.clone())));
    }
    db.audit(
        by,
        did::PAIRED,
        &ticket.domain,
        None,
        "with a pairing ticket that server made",
    )
    .await?;
    tracing::info!(peer = %ticket.domain, "paired with another server");
    Ok(Ok(()))
}

fn refuse(reason: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(Refusal {
            reason: reason.to_string(),
        }),
    )
        .into_response()
}

/// `POST /s2s/1/pair`: another server holds a pairing ticket of this
/// one's.
pub(crate) async fn pair(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, Response> {
    let signed = Signed::read(request, &state, true).await?;
    let Some(federation) = state.federation.clone() else {
        return Err(StatusCode::NOT_FOUND.into_response());
    };
    let internal = |e: anyhow::Error| {
        tracing::error!("pairing with another server: {e:#}");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    };
    let asked: PairRequest = signed.json()?;
    if asked.nonce.len() > MAX_NONCE {
        return Err(bad_request("the nonce is too long"));
    }
    // A block the operator set a moment ago, which the running server
    // has not read yet, holds too: looked up before the ticket is used.
    let (_, blocked) = state.db.federation_policy().await.map_err(internal)?;
    if blocked
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&signed.origin))
    {
        return Err(refuse(refusal::NOT_FEDERATING));
    }
    let (id, maker) = match state
        .db
        .use_pair_ticket(&asked.ticket)
        .await
        .map_err(internal)?
    {
        Ok(used) => used,
        Err(why) => {
            return Err(refuse(match why {
                TicketRefusal::Expired => refusal::PAIR_EXPIRED,
                TicketRefusal::UsedUp => refusal::PAIR_USED,
                TicketRefusal::Unknown | TicketRefusal::Needed | TicketRefusal::Terms => {
                    refusal::PAIR_UNKNOWN
                }
            }));
        }
    };
    if !state
        .db
        .allow_unless_blocked(&signed.origin)
        .await
        .map_err(internal)?
    {
        return Err(refuse(refusal::NOT_FEDERATING));
    }
    state
        .db
        .audit(
            &maker,
            did::PAIRED,
            &signed.origin,
            None,
            &format!("with pairing ticket number {id}"),
        )
        .await
        .map_err(internal)?;
    // At once, and not when the lists are next looked at: the other
    // server may send its next request right away.
    federation.reload().await.map_err(internal)?;
    tracing::info!(peer = %signed.origin, "paired with another server");
    // Only this side is done: the other server puts this one on its
    // list when it has checked the answer below, which this server
    // does not hear of.
    crate::admin::tell_staff(
        &state,
        heimdall_proto::ServerRole::Owner,
        format!(
            "{0} used a pairing ticket: it is on this server's allow list. The pairing is complete when {0} has checked this server's answer.",
            signed.origin
        ),
    );
    let body: Bytes = serde_json::to_vec(&PairAnswer {
        domain: state.config.domain.clone(),
        peer: signed.origin.clone(),
        nonce: asked.nonce,
    })
    .map_err(|e| internal(e.into()))?
    .into();
    let headers = federation.sign_pair_answer(&body).await.map_err(internal)?;
    Ok((StatusCode::OK, headers, body).into_response())
}
