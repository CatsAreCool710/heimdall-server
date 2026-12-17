//! Deliver only a verified accepted revision. A lease is never written
//! here. The signed state and its causes already survive a restart.
use super::*;
use hermod_proto::{
    proposed::{NOMINATION_SECONDS, Nominated},
    wire::Request,
};

impl Db {
    pub(crate) async fn published(&self, room: &str) -> anyhow::Result<Option<Id>> {
        let row =
            sqlx::query_scalar::<_, Vec<u8>>("SELECT snapshot FROM public_heads WHERE room=?")
                .bind(room)
                .fetch_optional(&self.pool)
                .await?;
        Ok(match row {
            Some(v) => Some(Id(v.as_slice().try_into()?)),
            None => None,
        })
    }

    /// Confirm that a bound device returned for state in its accepted
    /// place. A tentative join never has a matching occupied leaf.
    pub(crate) async fn acknowledge_place(
        &self,
        user: i64,
        s: &Session,
    ) -> anyhow::Result<Option<u64>> {
        let room = &s.binding().challenge.room;
        let mut tx = self.begin_write().await?;
        if directory(&mut tx, user, s).await?.is_none() {
            return Ok(None);
        }
        let Some(group) = live::Live::load(&mut tx, room).await? else {
            return Ok(None);
        };
        let Some(member) = group.member(s) else {
            return Ok(None);
        };
        let mut scope = group.head.attempt.clone();
        scope.control_revision = group.at.control_revision;
        scope.operation = Operation::Renew;
        if !access(&mut tx, s, &group.head.channel, &scope).await? {
            return Ok(None);
        }
        let confirmed = sqlx::query(
            "UPDATE group_admissions SET confirmed=1 WHERE room=? AND leaf=? AND confirmed=0",
        )
        .bind(room)
        .bind(member.leaf)
        .execute(&mut *tx)
        .await?;
        if confirmed.rows_affected() == 1
            && let Some(proof) = admissions::stored(&mut tx, member).await?
            && proof.scope(&group.head.channel, member).is_some()
            && !removals::causes(&mut tx, &group)
                .await?
                .iter()
                .any(|(a, _)| a == member)
        {
            places::confirm_public(
                &mut tx,
                &group.head.channel,
                member,
                &s.binding().membership,
                proof.head,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(Some(group.at.epoch))
    }

    /// Read the last accepted commit and the matching announcement for
    /// this session. The live notification uses the same record as replay.
    pub(crate) async fn publication(
        &self,
        user: i64,
        s: &Session,
        now: i64,
    ) -> anyhow::Result<Option<Publication>> {
        let room = &s.binding().challenge.room;
        let mut tx = self.pool.begin().await?;
        if directory(&mut tx, user, s).await?.is_none() {
            return Ok(None);
        }
        let Some(live) = live::Live::load(&mut tx, room).await? else {
            return Ok(None);
        };
        let Some(member) = live.member(s) else {
            return Ok(None);
        };
        let mut scope = live.head.attempt.clone();
        scope.operation = Operation::Renew;
        scope.control_revision = live.at.control_revision;
        if !access(&mut tx, s, &live.head.channel, &scope).await?
            || !sqlx::query_scalar::<_, bool>(
                "SELECT confirmed FROM group_admissions WHERE room=? AND leaf=?",
            )
            .bind(room)
            .bind(member.leaf)
            .fetch_one(&mut *tx)
            .await?
        {
            return Ok(None);
        }
        let Some(row)=sqlx::query("SELECT p.snapshot,b.batch,b.state FROM public_heads p JOIN group_batches b ON p.room=b.room
            WHERE p.room=? AND b.revision=?")
            .bind(room).bind(i64::try_from(live.at.revision)?).fetch_optional(&mut *tx).await? else{return Ok(None)};
        let snapshot = Id(row.try_get::<&[u8], _>("snapshot")?.try_into()?);
        let signed = serde_json::from_slice(row.try_get("state")?)?;
        let announcement = announcement::event(&mut tx, &live, signed).await?;
        let commit = replay::read(
            &mut tx,
            &live,
            snapshot,
            &Request::Replay {
                position: live.at.clone(),
                snapshot,
                after: live.at.epoch.saturating_sub(1),
            },
        )
        .await?
        .filter(|e| matches!(e, Event::Commit { .. }));
        let ch = &s.binding().challenge;
        let nomination = if let Some(batch) = removals::authorized(&mut tx, &live, member).await? {
            let offer = Nominated {
                position: live.at.clone(),
                batch: batch.batch,
                session: ch.session,
                expires: ch.expires.min(now.saturating_add(NOMINATION_SECONDS)),
            };
            offer.for_device(s.binding(), member, now).then_some(offer)
        } else {
            None
        };
        Ok(Some(Publication {
            snapshot,
            at: live.at.clone(),
            member: member.clone(),
            commit,
            announcement,
            nomination,
        }))
    }
}
pub(crate) struct Publication {
    pub snapshot: Id,
    pub at: Position,
    pub member: Admission,
    pub commit: Option<Event>,
    pub announcement: Event,
    pub nomination: Option<Nominated>,
}
