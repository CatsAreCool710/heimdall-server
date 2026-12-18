//! Seal the contiguous end of the accepted transcript before retiring
//! it. Only the new restart headers can keep these rows alive.
use super::*;
use hermod_proto::binding::Account;
use hermod_proto::objects::REPLAY_COMMITS;
use hermod_proto::restart::StartOver;
use hermod_proto::restart::handshake::{self, Delivery, Handshake, Lookup};

pub(super) fn reader(receipt: Digest, who: &Account) -> Digest {
    Digest::of(
        "prior handshake reader",
        &[
            &receipt.0,
            &who.incarnation.0,
            &who.identity,
            who.address.as_bytes(),
        ],
    )
}

pub(in crate::db::groups::restart) async fn save(
    conn: &mut SqliteConnection,
    live: &Live,
    start: &StartOver,
    snapshot: Id,
    receipt: Digest,
    time: i64,
) -> anyhow::Result<()> {
    let old = &live.at.group;
    let room = &start.create.attempt.group.room;
    let last = live.at.epoch;
    let mut wanted = start.previous;
    let mut saved = 0usize;
    for distance in 0..REPLAY_COMMITS - 1 {
        let Some(epoch) = last.checked_sub(distance as u64).filter(|n| *n > 1) else {
            break;
        };
        let Some(row) = sqlx::query(
            "SELECT accepted,change,evidence FROM group_replay WHERE room=? AND epoch=?",
        )
        .bind(&old.room)
        .bind(i64::try_from(epoch)?)
        .fetch_optional(&mut *conn)
        .await?
        else {
            break;
        };
        let accepted = row.try_get("accepted")?;
        if !handshake::retained(accepted, time, epoch, last, 1) {
            break;
        }
        let record: crate::db::groups::replay::Saved =
            serde_json::from_slice(row.try_get("evidence")?)?;
        if matches!(
            record.commit.attempt.operation,
            Operation::Adopt | Operation::Create | Operation::StartOver
        ) {
            break;
        }
        let Some(h) = record.head.open(&record.evidence.actor.device_key) else {
            break;
        };
        let Some(previous) = h.previous else { break };
        ensure!(
            h.epoch == epoch
                && h.attempt == record.commit.attempt
                && record.head.digest() == wanted,
            "invalid prior replay chain"
        );
        let item = Handshake {
            head: record.head,
            evidence: record.evidence,
            commit: row.try_get("change")?,
            sealed_join: record
                .sealed_join
                .as_deref()
                .map(|s| hermod_proto::from_b64(s).context("invalid sealed join"))
                .transpose()?,
        };
        let sealed = hermod_mls::handshake::retain(
            &start.handshakes,
            &live.head.channel,
            old,
            receipt,
            previous,
            &item,
        )?;
        sqlx::query("INSERT INTO retired_handshakes(room,snapshot,previous,epoch,last_epoch,accepted,sealed)
          VALUES(?,?,?,?,?,?,?)").bind(room).bind(snapshot.0.as_slice()).bind(previous.0.as_slice()).bind(i64::try_from(epoch)?)
          .bind(i64::try_from(last)?).bind(accepted).bind(sealed).execute(&mut *conn).await?;
        wanted = previous;
        saved += 1;
    }
    if saved > 0 {
        for leaf in &live.places {
            let since = leaf.admitted.unwrap_or_default();
            if since >= last {
                continue;
            }
            sqlx::query("INSERT INTO retired_readers(room,snapshot,fingerprint,admitted)
              VALUES(?,?,?,?) ON CONFLICT(room,snapshot,fingerprint) DO UPDATE SET admitted=min(admitted,excluded.admitted)")
              .bind(room).bind(snapshot.0.as_slice()).bind(reader(receipt,&leaf.account).0.as_slice())
              .bind(i64::try_from(since)?).execute(&mut *conn).await?;
        }
    }
    Ok(())
}

pub(in crate::db::groups::restart) async fn read(
    conn: &mut SqliteConnection,
    session: &Session,
    request: &Signed<Lookup>,
    signer: &SigningKey,
) -> anyhow::Result<Option<Event>> {
    let binding = session.binding();
    let time = now();
    let Some(q) = request.lookup(binding, time) else {
        return Ok(None);
    };
    let Some(room) =
        sqlx::query_scalar::<_, String>("SELECT room FROM restart_access WHERE previous=?")
            .bind(serde_json::to_vec(&q.group)?)
            .fetch_optional(&mut *conn)
            .await?
    else {
        return Ok(None);
    };
    let Some(access) = Access::load(conn, session, &room).await? else {
        return Ok(None);
    };
    let who = device(session)?;
    if access.previous != q.group
        || access.receipt != q.receipt
        || access.authority.channel != q.channel
        || access.recipient(conn, &who).await?.is_none()
    {
        return Ok(None);
    }
    let Some((_, snapshot)) = access.retained(conn).await? else {
        return Ok(None);
    };
    if q.grant.is_some() {
        let Some(data) = successor(conn, &access, &who, &q).await? else {
            return Ok(None);
        };
        return part(request, binding, time, &data, q.index, signer);
    }
    let Some(row)=sqlx::query("SELECT h.sealed,h.accepted,h.epoch,h.last_epoch FROM retired_handshakes h
        JOIN retired_readers r USING(room,snapshot)
        WHERE h.room=? AND h.snapshot=? AND h.previous=? AND r.fingerprint=? AND r.admitted<h.epoch")
        .bind(&room).bind(snapshot.0.as_slice()).bind(q.previous.0.as_slice()).bind(reader(q.receipt,&who.account).0.as_slice())
        .fetch_optional(&mut *conn).await? else{return Ok(None)};
    let data: &[u8] = row.try_get("sealed")?;
    if usize::from(q.index) * hermod_proto::TREE_PART >= data.len()
        || !handshake::retained(
            row.try_get("accepted")?,
            time,
            row.try_get::<i64, _>("epoch")?.try_into()?,
            row.try_get::<i64, _>("last_epoch")?.try_into()?,
            access.live.at.epoch,
        )
    {
        return Ok(None);
    }
    part(request, binding, time, data, q.index, signer)
}

fn part(
    request: &Signed<Lookup>,
    binding: &hermod_proto::binding::Binding,
    time: i64,
    data: &[u8],
    index: u8,
    signer: &SigningKey,
) -> anyhow::Result<Option<Event>> {
    if usize::from(index) * hermod_proto::TREE_PART >= data.len() {
        return Ok(None);
    }
    let ciphertext = hermod_mls::handshake::deliver(request, binding, time, data)?;
    let delivery = Signed::sign(&Delivery::new(request, &ciphertext), signer)
        .context("invalid handshake delivery")?;
    Ok(Some(Event::RetiredHandshake {
        delivery,
        ciphertext,
    }))
}

/// Reuse live handshake rows. Only the holder of this exact room
/// grant may request a part on the predecessor binding. The private
/// joining export and all application bytes stay out of the reply.
async fn successor(
    conn: &mut SqliteConnection,
    access: &Access,
    who: &Device,
    q: &Lookup,
) -> anyhow::Result<Option<Vec<u8>>> {
    let cursor = q.grant.context("missing grant cursor")?;
    if cursor.after >= access.live.at.epoch || !access.authority.private {
        return Ok(None);
    }
    let Some(row) = sqlx::query(
        "SELECT request,grant_record FROM restart_requests
        WHERE room=? AND recipient=? AND expires>? AND grant_record IS NOT NULL",
    )
    .bind(access.room())
    .bind(serde_json::to_vec(who)?)
    .bind(now())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let request: Signed<RestartKeyRequest> = serde_json::from_slice(row.try_get("request")?)?;
    let grant: Signed<RestartKeyGrant> = serde_json::from_slice(row.try_get("grant_record")?)?;
    let Some(recipient) = access.request(&request, who) else {
        return Ok(None);
    };
    if grant.digest() != cursor.grant
        || recipient.purpose != Purpose::Room
        || !access
            .current_grant(conn, &request, &recipient, &grant)
            .await?
    {
        return Ok(None);
    }
    let next = cursor.after + 1;
    let Some(row) = sqlx::query(
        "SELECT change,evidence FROM group_replay WHERE room=? AND epoch=? AND accepted>?",
    )
    .bind(access.room())
    .bind(i64::try_from(next)?)
    .bind(crate::db::groups::replay::cutoff(now()))
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    let record: crate::db::groups::replay::Saved =
        serde_json::from_slice(row.try_get("evidence")?)?;
    let item = Handshake {
        head: record.head,
        evidence: record.evidence,
        commit: row.try_get("change")?,
        sealed_join: record
            .sealed_join
            .as_deref()
            .map(|s| hermod_proto::from_b64(s).context("invalid sealed join"))
            .transpose()?,
    };
    let Some(h) = item.check(&q.channel, &access.live.at.group, q.previous) else {
        return Ok(None);
    };
    if h.epoch != next || h.attempt != record.commit.attempt {
        return Ok(None);
    }
    Ok(Some(serde_json::to_vec(&item)?))
}
