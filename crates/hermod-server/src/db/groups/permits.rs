//! Issued only while holding SQLite's writer lock. A source write
//! invalidates outstanding senders before committing its change. Voice
//! checks the in-memory permit for each frame without database I/O.
use super::*;
use parking_lot::{Mutex, RwLock};
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};

type ActiveRooms = HashMap<String, Weak<RwLock<bool>>>;
#[derive(Clone, Default)]
pub(crate) struct Permits(Arc<Mutex<ActiveRooms>>);

#[derive(Clone)]
pub(crate) struct Permit {
    live: Arc<RwLock<bool>>,
    member: Option<Arc<Admission>>,
    expires: Option<i64>,
}

impl Permit {
    pub(crate) fn admission(&self) -> Option<&Admission> {
        self.member.as_deref()
    }
    pub(crate) fn continues(&self, old: &Self) -> bool {
        Arc::ptr_eq(&self.live, &old.live)
            && self.member.is_some()
            && self.member == old.member
            && old.send(|| ()).is_some()
            && self.send(|| ()).is_some()
    }
    pub(crate) fn send<R>(&self, send: impl FnOnce() -> R) -> Option<R> {
        self.send_at(crate::history::now(), send)
    }
    pub(crate) fn expired(&self, now: i64) -> bool {
        self.expires.is_some_and(|deadline| now >= deadline)
    }
    pub(crate) fn send_at<R>(&self, now: i64, send: impl FnOnce() -> R) -> Option<R> {
        let allowed = self.live.read();
        if !*allowed || self.expired(now) {
            return None;
        }
        Some(send())
    }
}
impl Permits {
    fn issue(&self, room: &str, member: Option<Arc<Admission>>, expires: Option<i64>) -> Permit {
        let mut rooms = self.0.lock();
        if let Some(active) = rooms.get(room).and_then(Weak::upgrade) {
            return Permit {
                live: active,
                member,
                expires,
            };
        }
        rooms.retain(|_, v| v.strong_count() != 0);
        let active = Arc::new(RwLock::new(true));
        rooms.insert(room.into(), Arc::downgrade(&active));
        Permit {
            live: active,
            member,
            expires,
        }
    }
    pub(in crate::db) fn pause(&self, room: &str) {
        if let Some(live) = self.0.lock().remove(room).and_then(|w| w.upgrade()) {
            *live.write() = false;
        }
    }
    pub(in crate::db) fn pause_all(&self) {
        for live in self.0.lock().drain().filter_map(|(_, w)| w.upgrade()) {
            *live.write() = false;
        }
    }
}

impl Db {
    pub(crate) async fn send_permit(
        &self,
        room: &str,
        user: i64,
        session: Option<&Session>,
        epoch: Option<u64>,
    ) -> anyhow::Result<Option<Permit>> {
        let mut tx = self.begin_write().await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM room_generations WHERE room=?)")
                .bind(room)
                .fetch_one(&mut *tx)
                .await?;
        let mut member = None;
        if exists {
            let Some(s) = session.filter(|s| s.binding().challenge.room == room) else {
                return Ok(None);
            };
            if directory(&mut tx, user, s).await?.is_none() {
                return Ok(None);
            }
            let Some(live) = live::Live::load(&mut tx, room).await? else {
                return Ok(None);
            };
            let mut check = live.head.attempt.clone();
            check.operation = Operation::Renew;
            check.control_revision = live.at.control_revision;
            let Some(place) = live.member(s) else {
                return Ok(None);
            };
            if epoch.is_some_and(|e| e != live.at.epoch)
                || contacts::pending(&mut tx, room).await?
                || live.held(&mut tx).await?
                || !super::super::rotation::current(&mut tx, &live.key).await?
                || !access(&mut tx, s, &live.head.channel, &check).await?
            {
                return Ok(None);
            }
            member = Some(Arc::new(place.clone()));
        }
        let permit =
            self.permits
                .issue(room, member, session.map(|s| s.binding().challenge.expires));
        tx.commit().await?;
        Ok(Some(permit))
    }
}

/// Repeat the check inside the writer. A recording may have spent
/// time waiting for storage after the last packet was relayed.
pub(in crate::db) async fn blocked(
    conn: &mut SqliteConnection,
    room: &str,
    epoch: u64,
) -> anyhow::Result<bool> {
    let Some(row) = sqlx::query(
        "SELECT p.proposer, g.phase!='active' OR g.epoch!=?2
         OR EXISTS(SELECT 1 FROM channels c WHERE c.room_id=?1 AND (c.suspended_at!=0
            OR EXISTS(SELECT 1 FROM channel_holds h WHERE h.channel=c.id))) AS held
         FROM room_generations g LEFT JOIN public_heads p USING(room,generation) WHERE g.room=?1",
    )
    .bind(room)
    .bind(i64::try_from(epoch)?)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(false);
    };
    let Some(proposer) = row.try_get::<Option<&[u8]>, _>("proposer")? else {
        return Ok(true);
    };
    Ok(row.try_get::<bool, _>("held")?
        || contacts::pending(conn, room).await?
        || pending(conn, room).await?
        || !super::super::rotation::current(conn, &serde_json::from_slice(proposer)?).await?)
}

/// A history request cannot block its own completion. It and a
/// routine request for fresh keys are not removal authority.
pub(super) async fn pending(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM removal_causes WHERE room=?1)
         OR EXISTS(SELECT 1 FROM group_admissions WHERE room=?1 AND guest_wait)
         OR EXISTS(SELECT 1 FROM room_dues WHERE room=?1
            AND json_type(due,'$.history') IS NULL AND due NOT IN ('\"rules\"','\"refresh\"'))",
    )
    .bind(room)
    .fetch_one(conn)
    .await?)
}
