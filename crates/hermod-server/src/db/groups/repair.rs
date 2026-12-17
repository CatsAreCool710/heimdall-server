//! A reseal changes only the opaque GroupInfo and the fetch handle.
//! Bind it to a recent report for this exact public head.
use super::*;

impl Db {
    pub(crate) async fn report_snapshot(
        &self,
        user: i64,
        session: &Session,
        position: &Position,
        snapshot: Id,
    ) -> anyhow::Result<Option<Event>> {
        let room = &position.group.room;
        let mut tx = self.begin_write().await?;
        if &session.binding().challenge.room != room
            || directory(&mut tx, user, session).await?.is_none()
        {
            return Ok(None);
        }
        let Some(live) = live::Live::load(&mut tx, room).await? else {
            return Ok(None);
        };
        let mut check = live.head.attempt.clone();
        check.control_revision = live.at.control_revision;
        check.operation = if live.member(session).is_some() {
            Operation::Renew
        } else {
            Operation::Join
        };
        if live.at != *position
            || live.held(&mut tx).await?
            || !access(&mut tx, session, &live.head.channel, &check).await?
        {
            return Ok(None);
        }
        let now = crate::history::now();
        let row=sqlx::query("INSERT INTO group_repairs(room,snapshot,requested)
            SELECT room,snapshot,? FROM public_heads WHERE room=? AND snapshot=?
            ON CONFLICT(room) DO UPDATE SET snapshot=excluded.snapshot,requested=excluded.requested
            WHERE group_repairs.snapshot!=excluded.snapshot OR group_repairs.requested<=excluded.requested-60")
            .bind(now).bind(room).bind(snapshot.0.as_slice()).execute(&mut *tx).await?;
        if row.rows_affected() != 1 {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(Event::RefreshInfo {
            position: position.clone(),
            snapshot,
            context: live.head.context,
            tree: live.head.tree,
        }))
    }

    pub(crate) async fn can_refresh(
        &self,
        user: i64,
        session: &Session,
        position: &Position,
    ) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let room = &position.group.room;
        if &session.binding().challenge.room != room
            || directory(&mut tx, user, session).await?.is_none()
        {
            return Ok(false);
        }
        let Some(live) = live::Live::load(&mut tx, room).await? else {
            return Ok(false);
        };
        let mut check = live.head.attempt.clone();
        check.operation = Operation::Repair;
        check.control_revision = live.at.control_revision;
        Ok(live.at == *position
            && live.member(session).is_some()
            && access(&mut tx, session, &live.head.channel, &check).await?)
    }
}

pub(super) async fn replace(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    session: &Session,
    m: &Mutation,
    change: Change,
    key: &Proposer,
    now: i64,
) -> anyhow::Result<Option<Event>> {
    let Change::Repair {
        snapshot,
        context,
        tree,
        commit,
    } = change
    else {
        return Ok(None);
    };
    let a = &m.attempt;
    let room = &a.group.room;
    let Some(live) = live::Live::load(&mut tx, room).await? else {
        return Ok(None);
    };
    if live.member(session).is_none() || !access(&mut tx, session, &live.head.channel, a).await? {
        return Ok(None);
    }
    if !live.at.matches(a)
        || live.key != *key
        || live.held(&mut tx).await?
        || context != live.head.context
        || tree != live.head.tree
    {
        return finish(
            tx,
            session,
            m,
            live.at,
            Outcome::Rejected {
                reason: Reason::Stale,
            },
            None,
        )
        .await;
    }
    let Some(bytes) = uploads::consume(&mut tx, session, &commit, now).await? else {
        return Ok(None);
    };
    let done = sqlx::query(
        "UPDATE public_heads SET snapshot=?,sealed_info=?
        WHERE room=? AND snapshot=? AND EXISTS(SELECT 1 FROM group_repairs r
        WHERE r.room=public_heads.room AND r.snapshot=public_heads.snapshot AND r.requested>?)",
    )
    .bind(Id::fresh().0.as_slice())
    .bind(&bytes[&Object::SealedInfo])
    .bind(room)
    .bind(snapshot.0.as_slice())
    .bind(now.saturating_sub(300))
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return finish(
            tx,
            session,
            m,
            live.at,
            Outcome::Rejected {
                reason: Reason::Stale,
            },
            None,
        )
        .await;
    }
    finish(tx, session, m, live.at, Outcome::Accepted, Some(a.attempt)).await
}
