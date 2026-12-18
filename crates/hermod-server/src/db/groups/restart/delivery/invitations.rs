//! A lookup is a request for evidence, never an authorization. Require
//! a live review, a continuing place on each side and proof that the
//! reviewer belonged to the group when this ticket was accepted.
use super::*;
use hermod_proto::restart::{
    handshake,
    invitation::{Delivery, Lookup, Review as PurposeOfLookup, Scope as Inquiry},
};

pub(in crate::db::groups::restart) async fn save(
    conn: &mut SqliteConnection,
    live: &Live,
    room: &str,
    snapshot: Id,
    receipt: Digest,
    time: i64,
) -> anyhow::Result<()> {
    let old = &live.at.group;
    if old.room == room {
        return Ok(());
    }
    let last = live.at.epoch;
    // Move the disclosure boundary once. Older generations and
    // replaced places cascade away with their original anchors.
    sqlx::query(
        "UPDATE invitation_windows SET room=?,anchor=1,snapshot=?,last_epoch=?
        WHERE room=? AND snapshot IS NULL AND accepted>? AND accepted<=? AND ?-epoch+1<?",
    )
    .bind(room)
    .bind(snapshot.0.as_slice())
    .bind(i64::try_from(last)?)
    .bind(&old.room)
    .bind(crate::db::groups::replay::cutoff(time))
    .bind(time)
    .bind(i64::try_from(last)?)
    .bind(i64::try_from(REPLAY_COMMITS)?)
    .execute(&mut *conn)
    .await?;
    // A ticket accepted at epoch n is visible to those present at n.
    let latest = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT max(epoch) FROM invitation_windows WHERE room=? AND snapshot=?",
    )
    .bind(room)
    .bind(snapshot.0.as_slice())
    .fetch_one(&mut *conn)
    .await?
    .map(u64::try_from)
    .transpose()?;
    if let Some(latest) = latest {
        for leaf in &live.places {
            let since = leaf.admitted.unwrap_or_default();
            if since > latest {
                continue;
            }
            sqlx::query("INSERT INTO invitation_readers(room,snapshot,fingerprint,admitted)
              VALUES(?,?,?,?) ON CONFLICT(room,snapshot,fingerprint) DO UPDATE SET admitted=min(admitted,excluded.admitted)")
              .bind(room).bind(snapshot.0.as_slice()).bind(handshakes::reader(receipt,&leaf.account).0.as_slice())
              .bind(i64::try_from(since)?).execute(&mut *conn).await?;
        }
    }

    Ok(())
}

async fn pending(
    conn: &mut SqliteConnection,
    session: &Session,
    access: &Access,
    digest: Digest,
) -> anyhow::Result<Option<Place>> {
    if access.responder(conn, session).await?.is_none() {
        return Ok(None);
    }
    let Some(row) = sqlx::query(
        "SELECT recipient,request FROM restart_requests WHERE room=? AND digest=?
        AND expires>? AND grant_record IS NULL",
    )
    .bind(access.room())
    .bind(digest.0.as_slice())
    .bind(now())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let recipient: Device = serde_json::from_slice(row.try_get("recipient")?)?;
    let signed: Signed<RestartKeyRequest> = serde_json::from_slice(row.try_get("request")?)?;
    if signed.digest() != digest || access.request(&signed, &recipient).is_none() {
        return Ok(None);
    }
    access.recipient(conn, &recipient).await
}

async fn after(
    conn: &mut SqliteConnection,
    session: &Session,
    s: &Inquiry,
) -> anyhow::Result<Option<Place>> {
    let Some(a) = Access::load(conn, session, &s.attempt.group.room).await? else {
        return Ok(None);
    };
    let who = device(session)?;
    if !a.authority.private
        || a.authority.channel != s.channel
        || a.previous != s.previous
        || a.accepted != s.attempt
        || a.recipient(conn, &who).await?.is_none()
    {
        return Ok(None);
    }
    let Some((headers, snapshot)) = a.retained(conn).await? else {
        return Ok(None);
    };
    let Some(start) = headers.request.open(&headers.starter.key) else {
        return Ok(None);
    };
    if start.frozen != s.frozen
        || start.create.attempt != s.attempt
        || start.starter != headers.starter
        || start.place != headers.place.digest()
    {
        return Ok(None);
    }
    let current = match s.review {
        PurposeOfLookup::Starter { receipt } if receipt == a.receipt => {
            a.recipient(conn, &headers.starter).await?
        }
        PurposeOfLookup::Recipient { receipt, request } if receipt == a.receipt => {
            pending(conn, session, &a, request).await?
        }
        _ => None,
    };
    let Some(place) = current else {
        return Ok(None);
    };
    let Some(row)=sqlx::query("SELECT w.accepted,w.epoch,w.last_epoch FROM invitation_windows w
        JOIN invitation_readers r USING(room,snapshot)
        WHERE w.room=? AND w.snapshot=? AND w.address=? AND r.fingerprint=? AND r.admitted<=w.epoch")
        .bind(a.room()).bind(snapshot.0.as_slice()).bind(&place.account.address)
        .bind(handshakes::reader(a.receipt,&who.account).0.as_slice())
        .fetch_optional(conn).await? else{return Ok(None)};
    Ok(handshake::retained(
        row.try_get("accepted")?,
        now(),
        row.try_get::<i64, _>("epoch")?.try_into()?,
        row.try_get::<i64, _>("last_epoch")?.try_into()?,
        a.live.at.epoch,
    )
    .then_some(place))
}

async fn before(
    conn: &mut SqliteConnection,
    session: &Session,
    s: &Inquiry,
    live: &Live,
    checked: &Checked,
) -> anyhow::Result<Option<Place>> {
    let state = checked.verified.state();
    if !state.authority.private
        || state.authority.channel != s.channel
        || live.at.group != s.previous
        || checked.verified.frozen() != s.frozen
    {
        return Ok(None);
    }
    let Some(Event::RestartReview {
        request, starter, ..
    }) = activate::review(conn, checked, session, None).await?
    else {
        return Ok(None);
    };
    if s.review
        != (PurposeOfLookup::Approval {
            start: request.digest(),
        })
        || !request
            .open(&starter.key)
            .is_some_and(|r| r.frozen == s.frozen && r.create.attempt == s.attempt)
    {
        return Ok(None);
    }
    let Some(row) = sqlx::query(
        "SELECT epoch,accepted FROM invitation_windows
        WHERE room=? AND address=? AND snapshot IS NULL",
    )
    .bind(&s.previous.room)
    .bind(&starter.account.address)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let at: u64 = row.try_get::<i64, _>("epoch")?.try_into()?;
    let reader = &session.binding().challenge.account;
    if !live
        .places
        .iter()
        .any(|p| &p.account == reader && p.admitted.unwrap_or_default() <= at)
        || !handshake::retained(row.try_get("accepted")?, now(), at, live.at.epoch, 1)
    {
        return Ok(None);
    }
    places::continuing(conn, &s.previous.room, &state.authority, &starter.account).await
}

pub(in crate::db::groups::restart) async fn read(
    conn: &mut SqliteConnection,
    session: &Session,
    request: &Signed<Lookup>,
    signer: &SigningKey,
    review: Option<(&Live, &Checked)>,
) -> anyhow::Result<Option<Event>> {
    let binding = session.binding();
    let Some(q) = request.lookup(binding, now()) else {
        return Ok(None);
    };
    let scope = &q.scope;
    let (room, place) = match review {
        Some((live, checked)) => (
            &scope.previous.room,
            before(conn, session, scope, live, checked).await?,
        ),
        None => (
            &scope.attempt.group.room,
            after(conn, session, scope).await?,
        ),
    };
    let Some(current) = place else {
        return Ok(None);
    };
    let Some(facts) = places::invitation(conn, room, scope, &current).await? else {
        return Ok(None);
    };
    let ciphertext = hermod_mls::handshake::deliver_invitation(request, binding, now(), &facts)?;
    let delivery = Signed::sign(&Delivery::new(request, &ciphertext), signer)
        .context("Invalid admission response")?;
    Ok(Some(Event::RestartInvitation {
        delivery,
        ciphertext,
    }))
}
