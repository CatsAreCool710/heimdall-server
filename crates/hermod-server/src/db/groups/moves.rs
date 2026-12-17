//! A normal move has one final audience. Preserve only the signed
//! changes still available to it. Never reopen the observer for a reader.
use super::*;
use crate::db::{ChannelMove, generations};
use hermod_proto::{
    binding::Account,
    objects::{REPLAY_COMMITS, REPLAY_DAYS},
    wire::MoveReplay,
};

fn reader(room: &str, account: &Account, device: &str, key: &[u8], member: &[u8; 32]) -> Digest {
    Digest::of(
        "channel move reader",
        &[
            room.as_bytes(),
            account.address.as_bytes(),
            &account.incarnation.0,
            &account.identity,
            device.as_bytes(),
            key,
            member,
        ],
    )
}

fn cutoff() -> i64 {
    crate::history::now().saturating_sub((REPLAY_DAYS * 86400) as i64)
}

/// Under the move writer, before changing the channel's address.
/// Roll back the redirect on *any* missing proof or pending exclusion.
pub(in crate::db) async fn freeze(
    conn: &mut SqliteConnection,
    m: &ChannelMove<'_>,
) -> anyhow::Result<bool> {
    let room = m.room;
    let Some(live) = live::Live::load(conn, room).await? else {
        return Ok(!sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM room_generations WHERE room=?)",
        )
        .bind(room)
        .fetch_one(conn)
        .await?);
    };
    let Some((user, session)) = m.actor else {
        return Ok(false);
    };
    let b = session.binding();
    let Some(policy) = &m.state.policy else {
        return Ok(false);
    };
    let Some(rules) = m.state.rules_for(m.new_room, None) else {
        return Ok(false);
    };
    let mut scope = live.head.attempt.clone();
    scope.operation = Operation::Renew;
    scope.control_revision = live.at.control_revision;
    if live.at.epoch != m.epoch
        || policy.by != b.challenge.account.identity
        || live.member(session).is_none()
        || directory(conn, user, session).await?.is_none()
        || !access(conn, session, &live.head.channel, &scope).await?
        || live.held(conn).await?
        || !super::super::rotation::current(conn, &live.key).await?
        || live
            .places
            .iter()
            .any(|p| !rules.allows(&p.account.address))
    {
        return Ok(false);
    }
    let window = MoveReplay {
        channel: live.head.channel,
        position: live.at,
        snapshot: Id::fresh(),
    };
    sqlx::query("INSERT INTO move_windows(room,window) VALUES(?,?)")
        .bind(room)
        .bind(serde_json::to_vec(&window)?)
        .execute(&mut *conn)
        .await?;
    let copied = sqlx::query(
        "INSERT INTO move_changes(room,epoch,accepted,change,evidence)
        SELECT room,epoch,accepted,change,evidence FROM group_replay
        WHERE room=? AND accepted>? AND epoch>?",
    )
    .bind(room)
    .bind(cutoff())
    .bind(i64::try_from(
        m.epoch.saturating_sub(REPLAY_COMMITS as u64),
    )?)
    .execute(&mut *conn)
    .await?;
    if copied.rows_affected() == 0 {
        sqlx::query("DELETE FROM move_windows WHERE room=?")
            .bind(room)
            .execute(&mut *conn)
            .await?;
    } else {
        for p in live.places {
            let digest = reader(
                room,
                &p.account,
                &p.device,
                &p.device_key,
                &p.membership_key,
            );
            sqlx::query(
                "INSERT INTO move_readers(room,reader) VALUES(?,?)
                ON CONFLICT(room,reader) DO NOTHING",
            )
            .bind(room)
            .bind(digest.0.as_slice())
            .execute(&mut *conn)
            .await?;
        }
    }
    generations::retire_public(conn, room).await?;
    for sql in [
        "DELETE FROM history_handoffs WHERE room=?",
        "DELETE FROM history_bundles WHERE room=?",
        "DELETE FROM room_dues WHERE room=?",
    ] {
        sqlx::query(sql).bind(room).execute(&mut *conn).await?;
    }
    Ok(true)
}

/// The caller checks the current directory in the same transaction.
/// Recheck the old credential on every page, even for a known snapshot.
pub(super) async fn window(
    conn: &mut SqliteConnection,
    session: &Session,
) -> anyhow::Result<Option<MoveReplay>> {
    let b = session.binding();
    let ch = &b.challenge;
    let cert = &b.membership.cert;
    let id = reader(
        &ch.room,
        &ch.account,
        &cert.device,
        &cert.key,
        &b.membership_key,
    );
    let Some(row) = sqlx::query(
        "SELECT w.window,g.generation,g.epoch FROM move_windows w
        JOIN move_readers r USING(room) JOIN room_generations g USING(room)
        WHERE w.room=?1 AND r.reader=?2 AND g.phase='moved'
          AND EXISTS(SELECT 1 FROM move_changes WHERE room=?1 AND accepted>?3)
          AND NOT EXISTS(SELECT 1 FROM account_lifetimes l JOIN users u ON u.id=l.account
              WHERE l.incarnation=?4 AND u.suspended_until>unixepoch())",
    )
    .bind(&ch.room)
    .bind(id.0.as_slice())
    .bind(cutoff())
    .bind(ch.account.incarnation.0.as_slice())
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    let window: MoveReplay = serde_json::from_slice(row.try_get("window")?)?;
    let at = &window.position;
    ensure!(
        window.channel.host == ch.hub
            && at.group.room == ch.room
            && at.group.generation == u64::try_from(row.try_get::<i64, _>("generation")?)?
            && at.epoch == u64::try_from(row.try_get::<i64, _>("epoch")?)?,
        "Invalid final replay scope"
    );
    Ok(Some(window))
}
