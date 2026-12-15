//! History handed to devices that joined a room
//! ([`hermod_proto::handoff`]): the hand-offs each device was given, and
//! the bundles that wait for it, for 7 days at most.

use super::Db;

/// A hand-off of history to one device of an account in a room.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Handoff {
    /// The due that asks for the one waiting, if any.
    pub due: Option<u64>,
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
        let row: Option<(Option<i64>, i64, bool, Option<i64>)> = sqlx::query_as(
            "SELECT due, count, bad, carrier FROM history_handoffs
             WHERE room = ? AND address = ? AND device = ?",
        )
        .bind(room)
        .bind(address)
        .bind(device)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(due, count, bad, carrier)| Handoff {
            due: due.and_then(|d| u64::try_from(d).ok()),
            count: u32::try_from(count).unwrap_or(u32::MAX),
            bad,
            carrier: carrier.and_then(|c| u64::try_from(c).ok()),
        }))
    }

    /// The due `due` asks for a hand-off to `device`, made at `now`.
    pub(crate) async fn handoff_asked(
        &self,
        room: &str,
        address: &str,
        device: &str,
        due: u64,
        now: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO history_handoffs (room, address, device, due, first_at)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (room, address, device) DO UPDATE SET due = excluded.due",
        )
        .bind(room)
        .bind(address)
        .bind(device)
        .bind(i64::try_from(due)?)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Keeps a part of the bundle `sender` sealed for due `due` of
    /// `room`, for the account at `address`. Says whether the sender's
    /// set is complete with it: then it is the one kept, and the due's
    /// other sets are dropped, its hand-off counted and the due made
    /// done by the caller. A set after the first complete one is not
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
        }
        tx.commit().await?;
        Ok(complete)
    }

    /// The complete bundles of `room` that wait, by the account they are
    /// for, each in order of its parts.
    pub(crate) async fn waiting_bundles(
        &self,
        room: &str,
    ) -> anyhow::Result<Vec<(String, Vec<BundlePart>)>> {
        let rows: Vec<(String, i64, i64, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT address, due, part, parts, data FROM history_bundles
             WHERE room = ? AND complete = 1 ORDER BY address, due, part",
        )
        .bind(room)
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<(String, Vec<BundlePart>)> = Vec::new();
        for (address, due, part, parts, data) in rows {
            let part = BundlePart {
                due: u64::try_from(due)?,
                part: u32::try_from(part)?,
                parts: u32::try_from(parts)?,
                data,
            };
            match out.last_mut() {
                Some((a, list)) if *a == address => list.push(part),
                _ => out.push((address, vec![part])),
            }
        }
        Ok(out)
    }

    /// The bundles of `room` for the account at `address` were handed
    /// over: they are dropped.
    pub(crate) async fn bundles_handed(&self, room: &str, address: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM history_bundles WHERE room = ? AND address = ? AND complete = 1")
            .bind(room)
            .bind(address)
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
    ) -> anyhow::Result<bool> {
        let changed = sqlx::query(
            "UPDATE history_handoffs SET bad = 1
             WHERE room = ? AND address = ? AND handed = ? AND count = 1",
        )
        .bind(room)
        .bind(address)
        .bind(i64::try_from(due)?)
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
        sqlx::query("DELETE FROM history_handoffs WHERE first_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
