//! History handed to devices that joined a room
//! ([`hermod_proto::handoff`]): the hand-offs each device was given, and
//! the bundles that wait for it, for 7 days at most.

use super::{Db, Permit};
use hermod_proto::{binding::Admission, due::Due};
use sqlx::Row;

pub(crate) struct Waiting {
    pub address: String,
    pub due: u64,
    pub admission: Option<Admission>,
    pub parts: Vec<BundlePart>,
}

async fn unavailable(conn: &mut sqlx::SqliteConnection, room: &str) -> anyhow::Result<bool> {
    let Some(epoch) =
        sqlx::query_scalar::<_, i64>("SELECT epoch FROM room_generations WHERE room=?")
            .bind(room)
            .fetch_optional(&mut *conn)
            .await?
    else {
        return Ok(false);
    };
    super::groups::permits::blocked(conn, room, u64::try_from(epoch)?).await
}

/// A hand-off of history to one device of an account in a room.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Handoff {
    /// How many bundles the device was handed.
    pub count: u32,
    /// The last one's keys opened nothing.
    pub bad: bool,
    /// The connection that carried the last one.
    pub carrier: Option<u64>,
}

/// One part of a bundle that waits for its device.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BundlePart {
    pub due: u64,
    pub part: u32,
    pub parts: u32,
    pub data: Vec<u8>,
}

impl Db {
    /// The hand-off of `room`'s history to `device` of the account at
    /// `address` (as [`hermod_proto::account_key`] spells it).
    pub(crate) async fn handoff(
        &self,
        room: &str,
        address: &str,
        device: &str,
    ) -> anyhow::Result<Option<Handoff>> {
        let row: Option<(i64, bool, Option<i64>)> = sqlx::query_as(
            "SELECT count, bad, carrier FROM history_handoffs
             WHERE room = ? AND address = ? AND device = ?",
        )
        .bind(room)
        .bind(address)
        .bind(device)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(count, bad, carrier)| Handoff {
            count: u32::try_from(count).unwrap_or(u32::MAX),
            bad,
            carrier: carrier.and_then(|c| u64::try_from(c).ok()),
        }))
    }

    /// Replacing a request and assigning its new number are one write.
    /// A key from an earlier admission cannot claim the new one's window.
    pub(crate) async fn request_history(
        &self,
        room: &str,
        due: &Due,
        permit: &Permit,
        now: i64,
    ) -> anyhow::Result<Option<u64>> {
        let Due::History {
            address,
            device,
            key,
            epoch,
            ..
        } = due
        else {
            return Ok(None);
        };
        let address = hermod_proto::account_key(address);
        let mut tx = self.begin_write().await?;
        if permit.send(|| ()).is_none() {
            return Ok(None);
        }
        let admission = permit.admission().map(serde_json::to_vec).transpose()?;
        if let Some(place) = permit.admission() {
            if place.group.room != room
                || place.admitted != Some(*epoch)
                || key.epoch != *epoch
                || key.room != room
                || key.group != place.group.group
                || *device != place.device
                || key.device != *device
                || hermod_proto::account_key(&key.address) != address
                || hermod_proto::account_key(&place.account.address) != address
                || !key.verify(&place.device_key)
            {
                return Ok(None);
            }
            let within_window = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM group_admissions
                    WHERE room=? AND leaf=? AND admission=? AND history_until>?)",
            )
            .bind(room)
            .bind(place.leaf)
            .bind(&admission)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            if !within_window {
                return Ok(None);
            }
        }
        if unavailable(&mut tx, room).await? {
            return Ok(None);
        }
        let old=sqlx::query("SELECT due,count,bad,admission FROM history_handoffs WHERE room=? AND address=? AND device=?")
            .bind(room).bind(&address).bind(device).fetch_optional(&mut *tx).await?;
        if let Some(row) = old {
            let count: i64 = row.try_get("count")?;
            if row.try_get::<Option<Vec<u8>>, _>("admission")? != admission
                || count > 0 && (count >= 2 || !row.try_get::<bool, _>("bad")?)
            {
                return Ok(None);
            }
            if let Some(id) = row.try_get::<Option<i64>, _>("due")? {
                sqlx::query("DELETE FROM room_dues WHERE room=? AND id=?")
                    .bind(room)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("DELETE FROM history_bundles WHERE room=? AND due=?")
                    .bind(room)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        let id = Self::insert_due(&mut tx, room, due, now).await?;
        sqlx::query(
            "INSERT INTO history_handoffs(room,address,device,due,first_at,admission)
            VALUES(?,?,?,?,?,?) ON CONFLICT(room,address,device) DO UPDATE SET due=excluded.due",
        )
        .bind(room)
        .bind(&address)
        .bind(device)
        .bind(id)
        .bind(now)
        .bind(admission)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(u64::try_from(id)?))
    }

    /// Keeps a part of the bundle `sender` sealed for due `due` of
    /// `room`, for the account at `address`. Says whether the sender's
    /// set is complete with it: then it is the one kept, and the due's
    /// other sets are dropped, its hand-off counted and the request
    /// cleared in this same write. A set after the first complete one is not
    /// kept.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn add_bundle_part(
        &self,
        room: &str,
        due: u64,
        address: &str,
        sender: u64,
        part: u32,
        parts: u32,
        data: &[u8],
        now: i64,
    ) -> anyhow::Result<bool> {
        let due = i64::try_from(due)?;
        let sender = i64::try_from(sender)?;
        let mut tx = self.begin_write().await?;
        if unavailable(&mut tx, room).await?
            || !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM history_handoffs h JOIN room_dues d
            ON h.room=d.room AND h.due=d.id WHERE h.room=? AND h.due=? AND h.address=?
            AND h.first_at>? AND (h.admission IS NULL OR EXISTS(SELECT 1 FROM group_admissions g
            WHERE g.room=h.room AND g.admission=h.admission AND g.history_until>?)))",
            )
            .bind(room)
            .bind(due)
            .bind(address)
            .bind(now - i64::try_from(hermod_proto::handoff::HANDOFF_SECONDS)?)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?
        {
            return Ok(false);
        }
        let done: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM history_bundles WHERE room = ? AND due = ? AND complete = 1 LIMIT 1",
        )
        .bind(room)
        .bind(due)
        .fetch_optional(&mut *tx)
        .await?;
        if done.is_some() {
            return Ok(false);
        }
        // A set is all of one size.
        sqlx::query(
            "DELETE FROM history_bundles
             WHERE room = ? AND due = ? AND sender = ? AND parts != ?",
        )
        .bind(room)
        .bind(due)
        .bind(sender)
        .bind(parts)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT OR REPLACE INTO history_bundles
             (room, due, address, sender, part, parts, data, made_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(room)
        .bind(due)
        .bind(address)
        .bind(sender)
        .bind(part)
        .bind(parts)
        .bind(data)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let have: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM history_bundles WHERE room = ? AND due = ? AND sender = ?",
        )
        .bind(room)
        .bind(due)
        .bind(sender)
        .fetch_one(&mut *tx)
        .await?;
        let complete = have == i64::from(parts);
        if complete {
            sqlx::query(
                "UPDATE history_bundles SET complete = 1
                 WHERE room = ? AND due = ? AND sender = ?",
            )
            .bind(room)
            .bind(due)
            .bind(sender)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM history_bundles WHERE room = ? AND due = ? AND sender != ?")
                .bind(room)
                .bind(due)
                .bind(sender)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "UPDATE history_handoffs
                 SET handed = due, due = NULL, count = count + 1, bad = 0, carrier = ?
                 WHERE room = ? AND due = ?",
            )
            .bind(sender)
            .bind(room)
            .bind(due)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM room_dues WHERE room=? AND id=?")
                .bind(room)
                .bind(due)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(complete)
    }

    /// Keep each device's answer separate, even with several simultaneous
    /// joins from one account.
    pub(crate) async fn waiting_bundles(&self, room: &str) -> anyhow::Result<Vec<Waiting>> {
        let rows = sqlx::query(
            "SELECT b.address,b.due,b.part,b.parts,b.data,h.admission FROM history_bundles b
            JOIN history_handoffs h ON h.room=b.room AND h.address=b.address AND h.handed=b.due
            WHERE b.room=? AND b.complete=1 AND h.first_at>unixepoch()-?
            AND (h.admission IS NULL OR EXISTS(SELECT 1 FROM group_admissions g
                WHERE g.room=h.room AND g.admission=h.admission AND g.history_until>unixepoch()))
            ORDER BY b.due,b.part",
        )
        .bind(room)
        .bind(i64::try_from(hermod_proto::handoff::HANDOFF_SECONDS)?)
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<Waiting> = vec![];
        for row in rows {
            let due = u64::try_from(row.try_get::<i64, _>("due")?)?;
            if out.last().is_none_or(|old| old.due != due) {
                out.push(Waiting {
                    address: row.try_get("address")?,
                    due,
                    admission: row
                        .try_get::<Option<&[u8]>, _>("admission")?
                        .map(serde_json::from_slice)
                        .transpose()?,
                    parts: vec![],
                });
            }
            if let Some(answer) = out.last_mut() {
                answer.parts.push(BundlePart {
                    due,
                    part: row.try_get("part")?,
                    parts: row.try_get("parts")?,
                    data: row.try_get("data")?,
                });
            }
        }
        Ok(out)
    }

    pub(crate) async fn bundles_handed(&self, room: &str, due: u64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM history_bundles WHERE room=? AND due=? AND complete=1")
            .bind(room)
            .bind(i64::try_from(due)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The bundle of the due `due` of `room`, which the account at
    /// `address` was handed, opened nothing: the hand-off it answered
    /// may be made once more. Says whether there was one.
    pub(crate) async fn bundle_was_bad(
        &self,
        room: &str,
        address: &str,
        due: u64,
        permit: &Permit,
    ) -> anyhow::Result<bool> {
        let changed = sqlx::query(
            "UPDATE history_handoffs SET bad = 1
             WHERE room = ? AND address = ? AND handed = ? AND count = 1 AND admission IS ?",
        )
        .bind(room)
        .bind(address)
        .bind(i64::try_from(due)?)
        .bind(permit.admission().map(serde_json::to_vec).transpose()?)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() > 0)
    }

    /// Drops the bundles and hand-offs made before `before`.
    pub(crate) async fn sweep_handoffs(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM history_bundles WHERE made_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "DELETE FROM history_handoffs WHERE first_at < ?
            OR (admission IS NOT NULL AND NOT EXISTS(SELECT 1 FROM group_admissions g
                WHERE g.room=history_handoffs.room AND g.admission=history_handoffs.admission
                  AND g.history_until>unixepoch()))",
        )
        .bind(before)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
