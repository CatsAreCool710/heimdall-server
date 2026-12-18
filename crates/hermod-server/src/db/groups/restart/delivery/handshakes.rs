//! Seal the contiguous end of the accepted transcript before retiring
//! it. Only the new restart headers can keep these rows alive.
use super::*;
use hermod_proto::binding::Account;
use hermod_proto::objects::REPLAY_COMMITS;
use hermod_proto::restart::StartOver;
use hermod_proto::restart::handshake::{self, Delivery, Handshake, Lookup};

fn reader(receipt: Digest, who: &Account) -> Digest {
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
    let ciphertext = hermod_mls::handshake::deliver(request, binding, time, data)?;
    let delivery = Signed::sign(&Delivery::new(request, &ciphertext), signer)
        .context("invalid handshake delivery")?;
    Ok(Some(Event::RetiredHandshake {
        delivery,
        ciphertext,
    }))
}
