//! What rooms shared with other servers keep: for a room this server
//! hosts, which servers follow it and what waits to be sent them; for a
//! room another server hosts, that this server's people opened it, the
//! hub's numbers for what is kept of it here, and what the hub dropped.

use hermod_proto::Retention;
use sqlx::Row;

use super::Db;

/// Commit the final delivery before publishing the loss of the room.
/// This works even when there is no live relay, including at startup.
pub(super) async fn finish_followers(
    conn: &mut sqlx::SqliteConnection,
    room: &str,
) -> anyhow::Result<()> {
    let closed = serde_json::to_vec(&hermod_proto::federation::DeliveryItem::Closed)?;
    sqlx::query(
        "INSERT INTO federation_outbox(domain,room,at,item)
        SELECT domain,room,unixepoch(),? FROM room_followers WHERE room=?",
    )
    .bind(closed)
    .bind(room)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM room_followers WHERE room=?")
        .bind(room)
        .execute(conn)
        .await?;
    Ok(())
}

/// One thing waiting to be sent to another server.
pub struct Waiting {
    pub id: u64,
    pub room: String,
    pub at: i64,
    /// A `DeliveryItem`, as JSON.
    pub item: Vec<u8>,
}

/// The name a room another server hosts is filed under here.
pub fn hub_key(room: &str, hub: &str) -> String {
    format!("{room}@{hub}")
}

/// The most gaps kept for one room at another server.
const MAX_HUB_GAPS: i64 = 32;

/// The most dues kept for one hub that no link is up to
/// ([`Db::keep_hub_due`]).
pub const MAX_HUB_DUES: i64 = 1000;

impl Db {
    // --- a room this server hosts -------------------------------------------

    /// The number of the account `address` on another server, made the
    /// first time it is seen. Always above zero: callers negate it. An
    /// account not seen before is given a number only if `may_be_new`
    /// says so, which is asked for no other; none otherwise.
    pub async fn remote_member(
        &self,
        address: &str,
        now: i64,
        may_be_new: impl FnOnce() -> bool,
    ) -> anyhow::Result<Option<i64>> {
        let known: Option<i64> = sqlx::query_scalar(
            "UPDATE remote_members SET seen_at = ?2 WHERE address = ?1 RETURNING id",
        )
        .bind(address)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        if known.is_some() || !may_be_new() {
            return Ok(known);
        }
        Ok(Some(
            sqlx::query_scalar(
                "INSERT INTO remote_members (address, seen_at) VALUES (?1, ?2)
                 ON CONFLICT (address) DO UPDATE SET seen_at = excluded.seen_at RETURNING id",
            )
            .bind(address)
            .bind(now)
            .fetch_one(&self.pool)
            .await?,
        ))
    }

    /// The number of the account `address` on another server, if it was
    /// ever seen here. Always above zero: callers negate it.
    pub async fn remote_member_id(&self, address: &str) -> anyhow::Result<Option<i64>> {
        Ok(
            sqlx::query_scalar("SELECT id FROM remote_members WHERE address = ?")
                .bind(address)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Someone on `domain` opened `room`: what it keeps goes there too.
    pub async fn follow_room(&self, room: &str, domain: &str, now: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO room_followers (room, domain, seen_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (room, domain) DO UPDATE SET seen_at = excluded.seen_at",
        )
        .bind(room)
        .bind(domain)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Every room with a follower.
    pub async fn followed_rooms(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT DISTINCT room FROM room_followers")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// The servers that follow `room`.
    pub async fn room_followers(&self, room: &str) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT domain FROM room_followers WHERE room = ? ORDER BY domain")
                .bind(room)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Forgets followers none of whose people opened the room since
    /// `before`, every follower of a room that is gone when `room` names
    /// it, and gap notes older than `before`.
    pub async fn tidy_followers(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM room_followers WHERE seen_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM federation_outbox WHERE gap = 1 AND at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        // A hub nobody here opened a room at since is not owed them.
        sqlx::query("DELETE FROM hub_dues WHERE at < ? OR hub NOT IN (SELECT hub FROM hub_rooms)")
            .bind(before)
            .execute(&self.pool)
            .await?;
        // An account whose history setting a room still goes by keeps
        // its number: forgotten, it would get another when it is back,
        // and the setting left under the old one would hold the room
        // to it for good, with nobody able to change it. Dropping the
        // setting instead would keep the room's history longer than
        // that person chose. One with a place in an invite-only channel
        // keeps it, and its number, as long as a local member would
        // ([`hermod_proto::JOINED_MEMBER_DAYS`], by `Db::sweep`): its
        // place goes with its number, and it could not come back in
        // without an invitation.
        let forgotten = "seen_at < ?1
             AND NOT EXISTS (SELECT 1 FROM room_retention WHERE user_id = -remote_members.id)
             AND NOT EXISTS (SELECT 1 FROM channel_members m
                              JOIN channels c ON c.room_id = m.room
                              WHERE m.user_id = -remote_members.id AND c.name IS NULL)";
        sqlx::query(&format!(
            "DELETE FROM channel_members WHERE user_id < 0 AND -user_id IN
             (SELECT id FROM remote_members WHERE {forgotten})"
        ))
        .bind(before)
        .execute(&self.pool)
        .await?;
        sqlx::query(&format!("DELETE FROM remote_members WHERE {forgotten}"))
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// End forwarding on a change to local access.
    pub(crate) async fn unfollow_room(&self, room: &str) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query("DELETE FROM federation_outbox WHERE room=? AND gap=0")
            .bind(room)
            .execute(&mut *tx)
            .await?;
        finish_followers(&mut tx, room).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Wake only the previous followers. A new channel at the same
    /// address can already have followers of its own.
    pub(crate) async fn closure_destinations(&self, room: &str) -> anyhow::Result<Vec<String>> {
        let closed = serde_json::to_vec(&hermod_proto::federation::DeliveryItem::Closed)?;
        Ok(sqlx::query_scalar(
            "SELECT DISTINCT domain FROM federation_outbox WHERE room=? AND item=?",
        )
        .bind(room)
        .bind(closed)
        .fetch_all(&self.pool)
        .await?)
    }

    /// `domain` follows `room` no more: what waited for it of the room
    /// goes, `closed` is queued in its place, so that it deletes what it
    /// kept of the room, and nothing more of the room goes there.
    pub async fn stop_following(
        &self,
        room: &str,
        domain: &str,
        at: i64,
        closed: &[u8],
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM federation_outbox WHERE domain = ? AND room = ? AND gap = 0")
            .bind(domain)
            .bind(room)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO federation_outbox (domain, room, at, item) VALUES (?, ?, ?, ?)")
            .bind(domain)
            .bind(room)
            .bind(at)
            .bind(closed)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM room_followers WHERE room = ? AND domain = ?")
            .bind(room)
            .bind(domain)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    // --- the servers an operator lets into a channel ------------------------

    /// The servers the operator takes people from in the channel of
    /// `room`, in order; none for any server.
    pub async fn channel_servers(&self, room: &str) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT domain FROM channel_servers WHERE room = ? ORDER BY domain")
                .bind(room)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Whether the channel of `room` takes people from `domain`, another
    /// server: other servers can reach it, and `domain` is on the
    /// operator's list for it, or it has none.
    pub async fn channel_takes(&self, room: &str, domain: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM channels WHERE room_id = ?1 AND local != 0)
                AND (NOT EXISTS (SELECT 1 FROM channel_servers WHERE room = ?1)
                     OR EXISTS (SELECT 1 FROM channel_servers WHERE room = ?1 AND domain = ?2))",
        )
        .bind(room)
        .bind(domain.trim().to_ascii_lowercase())
        .fetch_one(&self.pool)
        .await?)
    }

    /// Puts `domain` on the list of the channel of `room`. False if it
    /// was on it. A running server takes the list into use by itself.
    pub async fn allow_channel_server(&self, room: &str, domain: &str) -> anyhow::Result<bool> {
        let added =
            sqlx::query("INSERT OR IGNORE INTO channel_servers (room, domain) VALUES (?, ?)")
                .bind(room)
                .bind(domain.trim().to_ascii_lowercase())
                .execute(&self.pool)
                .await?
                .rows_affected()
                > 0;
        if added {
            self.bump_federation().await?;
        }
        Ok(added)
    }

    /// Takes `domain` off the list of the channel of `room`, or with no
    /// domain takes the whole list away. Returns how many went.
    pub async fn remove_channel_server(
        &self,
        room: &str,
        domain: Option<&str>,
    ) -> anyhow::Result<u64> {
        let gone = match domain {
            Some(domain) => {
                sqlx::query("DELETE FROM channel_servers WHERE room = ? AND domain = ?")
                    .bind(room)
                    .bind(domain.trim().to_ascii_lowercase())
                    .execute(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("DELETE FROM channel_servers WHERE room = ?")
                    .bind(room)
                    .execute(&self.pool)
                    .await?
            }
        }
        .rows_affected();
        if gone > 0 {
            self.bump_federation().await?;
        }
        Ok(gone)
    }

    /// Each follower of a room whose channel's operator list leaves its
    /// server out: the room and the server.
    pub async fn unlisted_followers(&self) -> anyhow::Result<Vec<(String, String)>> {
        Ok(sqlx::query(
            "SELECT f.room, f.domain FROM room_followers f
             WHERE EXISTS (SELECT 1 FROM channel_servers s WHERE s.room = f.room)
               AND NOT EXISTS (SELECT 1 FROM channel_servers s
                               WHERE s.room = f.room AND s.domain = f.domain)",
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|row| (row.get("room"), row.get("domain")))
        .collect())
    }

    /// Every room whose channel has an operator's list of servers.
    pub async fn rooms_with_server_lists(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT DISTINCT room FROM channel_servers")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Puts `item` of `room` in the queue of each of `domains`.
    pub async fn queue_delivery(
        &self,
        domains: &[String],
        room: &str,
        at: i64,
        item: &[u8],
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        for domain in domains {
            sqlx::query(
                "INSERT INTO federation_outbox (domain, room, at, item) VALUES (?, ?, ?, ?)",
            )
            .bind(domain)
            .bind(room)
            .bind(at)
            .bind(item)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The first `limit` things waiting for `domain`.
    pub async fn waiting_deliveries(
        &self,
        domain: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<Waiting>> {
        Ok(sqlx::query(
            "SELECT id, room, at, item FROM federation_outbox WHERE domain = ? ORDER BY id LIMIT ?",
        )
        .bind(domain)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| Waiting {
            id: r.get::<i64, _>(0) as u64,
            room: r.get(1),
            at: r.get(2),
            item: r.get(3),
        })
        .collect())
    }

    /// Numbers deliveries from `floor` on, if they are not past it
    /// already. A hub calls this with the time in microseconds when it
    /// starts, so its numbers never fall below ones it gave before: not
    /// after its database was made anew, and not after it was put back
    /// from a backup. A follower takes no number twice, and would drop
    /// what came under one it has passed.
    pub async fn number_deliveries_from(&self, floor: u64) -> anyhow::Result<()> {
        let floor = i64::try_from(floor).unwrap_or(i64::MAX - 1);
        let mut tx = self.pool.begin().await?;
        let raised = sqlx::query(
            "UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'federation_outbox'",
        )
        .bind(floor)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if raised == 0 {
            sqlx::query("INSERT INTO sqlite_sequence (name, seq) VALUES ('federation_outbox', ?)")
                .bind(floor)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The highest number this server gave a delivery, or was told to
    /// number from, for tests.
    #[cfg(test)]
    pub async fn newest_delivery(&self) -> anyhow::Result<u64> {
        Ok(sqlx::query_scalar::<_, i64>(
            "SELECT seq FROM sqlite_sequence WHERE name = 'federation_outbox'",
        )
        .fetch_optional(&self.pool)
        .await?
        .unwrap_or(0) as u64)
    }

    /// The highest delivery handed to `domain`: it may have anything
    /// up to there, and has nothing past it that this server knows of.
    pub async fn deliveries_sent(&self, domain: &str) -> anyhow::Result<u64> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT sent FROM federation_sent WHERE domain = ?")
                .bind(domain)
                .fetch_optional(&self.pool)
                .await?
                .unwrap_or(0) as u64,
        )
    }

    /// Deliveries up to `sent` are about to be handed to `domain`.
    /// Written down before they go, so that one that arrives and is not
    /// answered for still counts as handed over.
    pub async fn sending_deliveries(&self, domain: &str, sent: u64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO federation_sent (domain, sent) VALUES (?1, ?2)
             ON CONFLICT (domain) DO UPDATE SET sent = MAX(sent, excluded.sent)",
        )
        .bind(domain)
        .bind(i64::try_from(sent).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// `domain` says it has deliveries up to `has`. `sent` is the
    /// highest that was handed to it before whatever it now answers
    /// for, or none to go by what is written down.
    ///
    /// What was handed to it up to `has` arrived and is deleted. What
    /// waits under a number up to `has` and was never handed to it did
    /// not arrive: that server passed the number under another
    /// delivery, from before this server's database was put back, and
    /// drops what comes under it. So everything not yet handed to it is
    /// numbered anew, past `has` and in the same order, and numbers from
    /// then on start there. Returns how many were deleted and how many
    /// numbered anew.
    pub async fn settle_deliveries(
        &self,
        domain: &str,
        has: u64,
        sent: Option<u64>,
    ) -> anyhow::Result<(u64, u64)> {
        let has = i64::try_from(has).unwrap_or(i64::MAX - 1);
        let mut tx = self.begin_write().await?;
        let sent = match sent {
            Some(sent) => {
                let sent = i64::try_from(sent).unwrap_or(i64::MAX - 1);
                sqlx::query(
                    "INSERT INTO federation_sent (domain, sent) VALUES (?1, ?2)
                     ON CONFLICT (domain) DO UPDATE SET sent = excluded.sent",
                )
                .bind(domain)
                .bind(sent)
                .execute(&mut *tx)
                .await?;
                sent
            }
            None => {
                sqlx::query_scalar::<_, i64>("SELECT sent FROM federation_sent WHERE domain = ?")
                    .bind(domain)
                    .fetch_optional(&mut *tx)
                    .await?
                    .unwrap_or(0)
            }
        };
        let deleted = sqlx::query("DELETE FROM federation_outbox WHERE domain = ? AND id <= ?")
            .bind(domain)
            .bind(has.min(sent))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        let passed: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM federation_outbox
              WHERE domain = ?1 AND id > ?2 AND id <= ?3)",
        )
        .bind(domain)
        .bind(sent)
        .bind(has)
        .fetch_one(&mut *tx)
        .await?;
        if !passed {
            tx.commit().await?;
            return Ok((deleted, 0));
        }
        sqlx::query(
            "UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'federation_outbox'",
        )
        .bind(has)
        .execute(&mut *tx)
        .await?;
        // Everything not handed over, and not only what it passed: what
        // came later stays later.
        let last: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(id), 0) FROM federation_outbox WHERE domain = ?",
        )
        .bind(domain)
        .fetch_one(&mut *tx)
        .await?;
        let moved = sqlx::query(
            "INSERT INTO federation_outbox (domain, room, at, gap, item)
             SELECT domain, room, at, gap, item FROM federation_outbox
             WHERE domain = ?1 AND id > ?2 AND id <= ?3 ORDER BY id",
        )
        .bind(domain)
        .bind(sent)
        .bind(last)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query("DELETE FROM federation_outbox WHERE domain = ? AND id > ? AND id <= ?")
            .bind(domain)
            .bind(sent)
            .bind(last)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((deleted, moved))
    }

    /// `domain` has everything up to and including delivery `through`.
    pub async fn delivered(&self, domain: &str, through: u64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM federation_outbox WHERE domain = ? AND id <= ?")
            .bind(domain)
            .bind(i64::try_from(through).unwrap_or(i64::MAX))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// How many things wait for `domain`, and their bytes.
    pub async fn deliveries_waiting(&self, domain: &str) -> anyhow::Result<(u64, u64)> {
        let row = sqlx::query(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(item)), 0) FROM federation_outbox WHERE domain = ?",
        )
        .bind(domain)
        .fetch_one(&self.pool)
        .await?;
        Ok((row.get::<i64, _>(0) as u64, row.get::<i64, _>(1) as u64))
    }

    /// The bytes of sealed items that wait for each server, without
    /// the notes of gaps.
    pub async fn queue_sizes(&self) -> anyhow::Result<Vec<(String, u64)>> {
        Ok(sqlx::query(
            "SELECT domain, SUM(LENGTH(item)) FROM federation_outbox WHERE gap = 0 GROUP BY domain",
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get::<i64, _>(1) as u64))
        .collect())
    }

    /// The servers something waits for.
    pub async fn delivery_domains(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT DISTINCT domain FROM federation_outbox")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// The servers that follow a room here, or that something waits for.
    pub async fn follower_domains(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT domain FROM room_followers UNION SELECT domain FROM federation_outbox",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Drops what has waited for `domain` since before `before`, and the
    /// oldest of what waits while it is more than `max_bytes` in all.
    /// Each room that lost something gets a note of the gap, made by
    /// `gap` from the times of the first and last item dropped. Returns
    /// how many items were dropped.
    pub async fn expire_deliveries(
        &self,
        domain: &str,
        before: i64,
        max_bytes: u64,
        gap: impl Fn(i64, i64) -> Vec<u8>,
    ) -> anyhow::Result<u64> {
        let mut tx = self.begin_write().await?;
        let rows = sqlx::query(
            "SELECT id, room, at, LENGTH(item) FROM federation_outbox
              WHERE domain = ? AND gap = 0 ORDER BY id",
        )
        .bind(domain)
        .fetch_all(&mut *tx)
        .await?;
        let mut total: u64 = rows.iter().map(|r| r.get::<i64, _>(3) as u64).sum();
        // Room to the times of the first and last item dropped.
        let mut gaps: Vec<(String, i64, i64)> = Vec::new();
        let mut dropped = 0u64;
        let mut last_id = 0i64;
        for row in &rows {
            let (id, room, at, size): (i64, String, i64, i64) =
                (row.get(0), row.get(1), row.get(2), row.get(3));
            if at >= before && total <= max_bytes {
                break;
            }
            total = total.saturating_sub(size as u64);
            dropped += 1;
            last_id = id;
            match gaps.iter_mut().find(|(r, _, _)| *r == room) {
                Some((_, from, to)) => {
                    *from = (*from).min(at);
                    *to = (*to).max(at);
                }
                None => gaps.push((room, at, at)),
            }
        }
        if dropped == 0 {
            return Ok(0);
        }
        sqlx::query("DELETE FROM federation_outbox WHERE domain = ? AND gap = 0 AND id <= ?")
            .bind(domain)
            .bind(last_id)
            .execute(&mut *tx)
            .await?;
        for (room, from, to) in gaps {
            sqlx::query(
                "INSERT INTO federation_outbox (domain, room, at, gap, item) VALUES (?, ?, ?, 1, ?)",
            )
            .bind(domain)
            .bind(&room)
            .bind(to)
            .bind(gap(from, to))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(dropped)
    }

    /// Forgets everything about `domain` as a follower: an operator
    /// blocked it.
    pub async fn drop_follower(&self, domain: &str) -> anyhow::Result<()> {
        for table in ["room_followers", "federation_outbox", "federation_sent"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE domain = ?"))
                .bind(domain)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    // --- a room another server hosts ----------------------------------------

    /// Someone here opened `room` at `hub`.
    pub async fn opened_hub_room(&self, room: &str, hub: &str, now: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO hub_rooms (room, hub, opened_at) VALUES (?1, ?2, ?3)
             ON CONFLICT (room, hub) DO UPDATE SET opened_at = excluded.opened_at",
        )
        .bind(room)
        .bind(hub)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Whether someone here opened `room` at `hub` since `since`.
    pub async fn is_hub_room(&self, room: &str, hub: &str, since: i64) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM hub_rooms WHERE room = ? AND hub = ? AND opened_at >= ?",
        )
        .bind(room)
        .bind(hub)
        .bind(since)
        .fetch_optional(&self.pool)
        .await?
        .is_some())
    }

    /// The servers that host rooms this server's people opened.
    pub async fn hubs(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar("SELECT DISTINCT hub FROM hub_rooms")
            .fetch_all(&self.pool)
            .await?)
    }

    /// Keeps `due`, as JSON, for `hub`, which no link is up to: at most
    /// [`MAX_HUB_DUES`] for one hub, the oldest dropped past that.
    pub async fn keep_hub_due(&self, hub: &str, due: &str, now: i64) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO hub_dues (hub, due, at) VALUES (?, ?, ?)")
            .bind(hub)
            .bind(due)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM hub_dues WHERE hub = ?1 AND id NOT IN
               (SELECT id FROM hub_dues WHERE hub = ?1 ORDER BY id DESC LIMIT ?2)",
        )
        .bind(hub)
        .bind(MAX_HUB_DUES)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The dues kept for `hub`, oldest first, taken: they are forgotten
    /// here.
    pub async fn take_hub_dues(&self, hub: &str) -> anyhow::Result<Vec<String>> {
        let mut tx = self.pool.begin().await?;
        let dues = sqlx::query_scalar("SELECT due FROM hub_dues WHERE hub = ? ORDER BY id")
            .bind(hub)
            .fetch_all(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM hub_dues WHERE hub = ?")
            .bind(hub)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(dues)
    }

    /// Rooms at other servers nobody here opened since `before` and of
    /// which nothing is kept any more, as (room, hub).
    pub async fn stale_hub_rooms(&self, before: i64) -> anyhow::Result<Vec<(String, String)>> {
        Ok(sqlx::query(
            "SELECT room, hub FROM hub_rooms h WHERE opened_at < ?
              AND NOT EXISTS (SELECT 1 FROM room_items i WHERE i.room = h.room || '@' || h.hub)",
        )
        .bind(before)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect())
    }

    /// Forgets `room` at `hub` and everything kept of it here.
    pub async fn forget_hub_room(&self, room: &str, hub: &str) -> anyhow::Result<()> {
        let key = hub_key(room, hub);
        self.purge_room(&key).await?;
        sqlx::query("DELETE FROM room_watches WHERE room_id = ?")
            .bind(&key)
            .execute(&self.pool)
            .await?;
        for table in ["hub_rooms", "hub_gaps"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE room = ? AND hub = ?"))
                .bind(room)
                .bind(hub)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Deletes the items kept here of `room` at `hub`, and nothing else
    /// of it.
    pub async fn forget_hub_items(&self, room: &str, hub: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM room_items WHERE room = ?")
            .bind(hub_key(room, hub))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// How many items are kept here of `room` at `hub`.
    pub async fn hub_items(&self, room: &str, hub: &str) -> anyhow::Result<u64> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM room_items WHERE room = ?")
                .bind(hub_key(room, hub))
                .fetch_one(&self.pool)
                .await? as u64,
        )
    }

    /// The last delivery this server has from `hub`.
    pub async fn delivered_through(&self, hub: &str) -> anyhow::Result<u64> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT through FROM federation_hubs WHERE domain = ?")
                .bind(hub)
                .fetch_optional(&self.pool)
                .await?
                .unwrap_or(0) as u64,
        )
    }

    pub async fn set_delivered_through(&self, hub: &str, through: u64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO federation_hubs (domain, through) VALUES (?1, ?2)
             ON CONFLICT (domain) DO UPDATE SET through = excluded.through",
        )
        .bind(hub)
        .bind(i64::try_from(through).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Keeps a sealed text message of a room another server hosts, filed
    /// under `key`, with the hub's number for it. Returns this server's
    /// number; the one it already has if the hub sent it before.
    pub async fn store_hub_text(
        &self,
        key: &str,
        hub_seq: u64,
        at: i64,
        epoch: u64,
        data: &[u8],
    ) -> anyhow::Result<Option<u64>> {
        if let Some(seq) = self.kept_hub_item(key, hub_seq, data).await? {
            return Ok(Some(seq));
        }
        let Some(seq) = self.store_text(key, None, at, epoch, data).await? else {
            return Ok(None);
        };
        sqlx::query("UPDATE room_items SET hub_seq = ? WHERE room = ? AND seq = ?")
            .bind(hub_seq as i64)
            .bind(key)
            .bind(seq as i64)
            .execute(&self.pool)
            .await?;
        Ok(Some(seq))
    }

    /// Keeps a voice turn of a room another server hosts, filed under
    /// `turn.room`, with the hub's number for it. `None` if the hub sent
    /// it before, or it cannot be kept.
    pub async fn store_hub_turn(
        &self,
        hub_seq: u64,
        turn: super::NewTurn<'_>,
    ) -> anyhow::Result<Option<hermod_proto::TurnInfo>> {
        if self
            .kept_hub_item(turn.room, hub_seq, turn.note)
            .await?
            .is_some()
        {
            return Ok(None);
        }
        let key = turn.room;
        let Some(stored) = self.store_turn(turn).await? else {
            return Ok(None);
        };
        sqlx::query("UPDATE room_items SET hub_seq = ? WHERE room = ? AND seq = ?")
            .bind(hub_seq as i64)
            .bind(key)
            .bind(stored.seq as i64)
            .execute(&self.pool)
            .await?;
        Ok(Some(stored))
    }

    /// Sets a push watch on `room` at `hub`, filed under the room's name
    /// here. False if this server's people did not open the room there,
    /// or it has as many watches as a room may.
    pub async fn watch_hub_room(
        &self,
        room: &str,
        hub: &str,
        watch: &str,
        endpoint: &str,
        keys: (&[u8], &[u8]),
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "INSERT INTO room_watches (room_id, watch, endpoint, p256dh, auth, refreshed_at)
             SELECT ?1, ?2, ?3, ?4, ?5, unixepoch()
             WHERE EXISTS (SELECT 1 FROM hub_rooms WHERE room = ?7 AND hub = ?8)
               AND ((SELECT COUNT(*) FROM room_watches WHERE room_id = ?1) < ?6
                    OR EXISTS (SELECT 1 FROM room_watches WHERE room_id = ?1 AND watch = ?2))
             ON CONFLICT (room_id, watch) DO UPDATE SET endpoint = excluded.endpoint, p256dh = excluded.p256dh, auth = excluded.auth,
                    refreshed_at = excluded.refreshed_at",
        )
        .bind(hub_key(room, hub))
        .bind(watch)
        .bind(endpoint)
        .bind(keys.0)
        .bind(keys.1)
        .bind(super::MAX_WATCHES_PER_ROOM)
        .bind(room)
        .bind(hub)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// This server's number for the item the hub numbered `hub_seq`, if
    /// it is the one whose sealed data (a message, or a turn's talk
    /// note) is `data`: the hub sent it before. Another item under that
    /// number means the hub's numbers came round, as they do when its
    /// database was put back from a copy: the hub no longer has the
    /// older item, which loses the number here, so that the new one can
    /// be kept under it and a deletion of the new one never reaches the
    /// old.
    async fn kept_hub_item(
        &self,
        key: &str,
        hub_seq: u64,
        data: &[u8],
    ) -> anyhow::Result<Option<u64>> {
        let kept = sqlx::query("SELECT seq, data FROM room_items WHERE room = ? AND hub_seq = ?")
            .bind(key)
            .bind(hub_seq as i64)
            .fetch_optional(&self.pool)
            .await?;
        let Some(kept) = kept else {
            return Ok(None);
        };
        let seq: i64 = kept.get(0);
        if kept.get::<Vec<u8>, _>(1) == data {
            return Ok(Some(seq as u64));
        }
        sqlx::query("UPDATE room_items SET hub_seq = NULL WHERE room = ? AND seq = ?")
            .bind(key)
            .bind(seq)
            .execute(&self.pool)
            .await?;
        Ok(None)
    }

    /// This server's number for the item the hub numbered `hub_seq`.
    pub async fn seq_of_hub_item(&self, key: &str, hub_seq: u64) -> anyhow::Result<Option<u64>> {
        Ok(sqlx::query_scalar::<_, i64>(
            "SELECT seq FROM room_items WHERE room = ? AND hub_seq = ?",
        )
        .bind(key)
        .bind(hub_seq as i64)
        .fetch_optional(&self.pool)
        .await?
        .map(|seq| seq as u64))
    }

    /// The hub's number for the item this server numbered `seq`.
    pub async fn hub_seq_of(&self, key: &str, seq: u64) -> anyhow::Result<Option<u64>> {
        Ok(sqlx::query_scalar::<_, Option<i64>>(
            "SELECT hub_seq FROM room_items WHERE room = ? AND seq = ?",
        )
        .bind(key)
        .bind(seq as i64)
        .fetch_optional(&self.pool)
        .await?
        .flatten()
        .map(|seq| seq as u64))
    }

    /// What the hub says is kept of a room it hosts: this server keeps
    /// no more.
    pub async fn set_hub_retention(&self, key: &str, retention: Retention) -> anyhow::Result<()> {
        self.set_room_retention(key, 0, retention).await
    }

    /// The hub dropped what it held for this server between two times.
    pub async fn add_hub_gap(
        &self,
        room: &str,
        hub: &str,
        from: i64,
        to: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO hub_gaps (room, hub, from_at, to_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (room, hub, from_at) DO UPDATE SET to_at = MAX(to_at, excluded.to_at)",
        )
        .bind(room)
        .bind(hub)
        .bind(from)
        .bind(to)
        .execute(&self.pool)
        .await?;
        // A hub says how many there are: only the newest are kept.
        sqlx::query(
            "DELETE FROM hub_gaps WHERE room = ?1 AND hub = ?2 AND from_at NOT IN
               (SELECT from_at FROM hub_gaps WHERE room = ?1 AND hub = ?2
                 ORDER BY to_at DESC, from_at DESC LIMIT ?3)",
        )
        .bind(room)
        .bind(hub)
        .bind(MAX_HUB_GAPS)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The gaps in `room` at `hub` that ended since `since`.
    pub async fn hub_gaps(
        &self,
        room: &str,
        hub: &str,
        since: i64,
    ) -> anyhow::Result<Vec<(i64, i64)>> {
        Ok(sqlx::query(
            "SELECT from_at, to_at FROM hub_gaps WHERE room = ? AND hub = ? AND to_at >= ? ORDER BY from_at",
        )
        .bind(room)
        .bind(hub)
        .bind(since)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect())
    }

    /// Forgets gaps that ended before `before`.
    pub async fn tidy_hub_gaps(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM hub_gaps WHERE to_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
