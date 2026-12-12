//! What the server's staff keep: who opened which channel lately (its
//! members), accounts kept out of a channel, blocked channel names,
//! reports, and closing a channel altogether.

use heimdall_proto::moderation::{ChannelState, Level};
use heimdall_proto::{ACTIVE_MEMBER_DAYS, Report, ServerChannel};
use sqlx::Row;

use super::{Db, forget_room, moved_from};

/// Most reports kept: past it, the oldest go.
pub const MAX_REPORTS: i64 = 1000;

/// A report as it comes in, for [`Db::add_report`].
pub struct NewReport<'a> {
    pub from: &'a str,
    pub about: &'a str,
    pub room: Option<&'a str>,
    pub channel: Option<&'a str>,
    pub reason: &'a str,
    pub quoted: Option<&'a str>,
    /// The server that hosts `room`, if it is another.
    pub hub: Option<&'a str>,
    /// The reporter lets the staff pass it on to another server's, and
    /// with their address.
    pub forward: bool,
    pub forward_with_name: bool,
    /// The server that passed it on to this one.
    pub forwarded_by: Option<&'a str>,
    /// When it was made: Unix time.
    pub at: i64,
}

const REPORT_COLUMNS: &str = "id, from_address, about, room, channel, reason, quoted, at,                               forward, forward_with_name, hub, forwarded_by, passed_to";

fn report_from(r: &sqlx::sqlite::SqliteRow) -> Report {
    Report {
        id: r.get("id"),
        from: r.get("from_address"),
        about: r.get("about"),
        room: r.get("room"),
        channel: r.get("channel"),
        reason: r.get("reason"),
        quoted: r.get("quoted"),
        at: r.get("at"),
        forward: r.get("forward"),
        forward_with_name: r.get("forward_with_name"),
        hub: r.get("hub"),
        forwarded_by: r.get("forwarded_by"),
        passed_to: r.get("passed_to"),
    }
}

/// The Unix time members who opened a channel before it no longer count.
fn members_since() -> i64 {
    crate::history::now() - i64::from(ACTIVE_MEMBER_DAYS) * 86_400
}

impl Db {
    // --- members ----------------------------------------------------------

    /// Account `user_id` opened channel `room` now.
    pub async fn note_member(&self, room: &str, user_id: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO channel_members (room, user_id, last_open) VALUES (?1, ?2, ?3)
             ON CONFLICT (room, user_id) DO UPDATE SET last_open = ?3",
        )
        .bind(room)
        .bind(user_id)
        .bind(crate::history::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// How many accounts opened channel `room` in the last
    /// [`ACTIVE_MEMBER_DAYS`] days, and whether `user_id` is one of them.
    pub async fn member_status(&self, room: &str, user_id: i64) -> anyhow::Result<(u32, bool)> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS members, COALESCE(SUM(user_id = ?2), 0) AS me
               FROM channel_members WHERE room = ?1 AND last_open >= ?3",
        )
        .bind(room)
        .bind(user_id)
        .bind(members_since())
        .fetch_one(&self.pool)
        .await?;
        Ok((
            u32::try_from(row.get::<i64, _>("members")).unwrap_or(u32::MAX),
            row.get::<i64, _>("me") > 0,
        ))
    }

    // --- kept out ---------------------------------------------------------

    /// Keeps account `user_id` out of channel `room`. False if it was
    /// already.
    pub async fn remove_from_channel(&self, room: &str, user_id: i64) -> anyhow::Result<bool> {
        let done =
            sqlx::query("INSERT OR IGNORE INTO channel_removals (room, user_id) VALUES (?, ?)")
                .bind(room)
                .bind(user_id)
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Lets account `user_id` into channel `room` again. False if it was
    /// not kept out.
    pub async fn allow_in_channel(&self, room: &str, user_id: i64) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM channel_removals WHERE room = ? AND user_id = ?")
            .bind(room)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Whether account `user_id` is kept out of `room`.
    pub async fn removed_from(&self, room: &str, user_id: i64) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channel_removals WHERE room = ? AND user_id = ?)",
        )
        .bind(room)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?)
    }

    // --- channels ---------------------------------------------------------

    /// Every channel as the server's staff see it, with `online` saying
    /// how many connections are in a room now.
    pub async fn server_channels(
        &self,
        online: impl Fn(&str) -> u32,
    ) -> anyhow::Result<Vec<ServerChannel>> {
        let rows = sqlx::query(
            "SELECT c.room_id, c.name, c.created_at, c.state,
                    (SELECT COUNT(*) FROM channel_members m
                      WHERE m.room = c.room_id AND m.last_open >= ?) AS members
               FROM channels c WHERE c.room_id IS NOT NULL ORDER BY c.name IS NULL, c.name, c.created_at",
        )
        .bind(members_since())
        .fetch_all(&self.pool)
        .await?;
        let removals = sqlx::query(
            "SELECT r.room, u.username FROM channel_removals r JOIN users u ON u.id = r.user_id
              ORDER BY u.username",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let room: String = r.get("room_id");
                let state = r
                    .get::<Option<String>, _>("state")
                    .and_then(|s| serde_json::from_str::<ChannelState>(&s).ok());
                let owners = state
                    .and_then(|s| s.admins(None))
                    .map(|a| {
                        a.roster
                            .admins
                            .into_iter()
                            .filter(|a| a.level == Level::Owner)
                            .map(|a| a.address)
                            .collect()
                    })
                    .unwrap_or_default();
                let removed = removals
                    .iter()
                    .filter(|x| x.get::<String, _>("room") == room)
                    .map(|x| x.get("username"))
                    .collect();
                ServerChannel {
                    online: online(&room),
                    name: r.get("name"),
                    created_at: r.get("created_at"),
                    owners,
                    members: u32::try_from(r.get::<i64, _>("members")).unwrap_or(u32::MAX),
                    removed,
                    room,
                }
            })
            .collect())
    }

    /// Closes the channel in `room`: it leaves the directory, and its room,
    /// group, history, welcome message, push watches, members and those
    /// kept out of it are deleted, with the rooms it moved away from.
    /// Returns the rooms that went (`room` first), or None if `room` is
    /// not a channel's.
    pub async fn close_channel(&self, room: &str) -> anyhow::Result<Option<Vec<String>>> {
        let mut tx = self.begin_write().await?;
        let done = sqlx::query("DELETE FROM channels WHERE room_id = ?")
            .bind(room)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Ok(None);
        }
        let mut gone = vec![room.to_string()];
        gone.extend(moved_from(&mut tx, room).await?);
        for r in &gone {
            forget_room(&mut tx, r).await?;
        }
        tx.commit().await?;
        Ok(Some(gone))
    }

    // --- blocked names ----------------------------------------------------

    /// Stops anyone making a public channel called `name`, however it is
    /// written. `Ok(false)` if it was blocked already, `Err` if it is no
    /// channel name.
    pub async fn block_name(&self, name: &str) -> anyhow::Result<Result<bool, String>> {
        let name = match heimdall_proto::validate_channel_name(name) {
            Ok(name) => name,
            Err(e) => return Ok(Err(format!("Invalid channel name: {e}."))),
        };
        let done =
            sqlx::query("INSERT OR IGNORE INTO blocked_names (name_key, name) VALUES (?, ?)")
                .bind(heimdall_proto::channel_key(&name))
                .bind(&name)
                .execute(&self.pool)
                .await?;
        Ok(Ok(done.rows_affected() > 0))
    }

    /// Lets a blocked name be used again. False if it was not blocked.
    pub async fn unblock_name(&self, name: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM blocked_names WHERE name_key = ?")
            .bind(heimdall_proto::channel_key(name))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The blocked names, as they were typed.
    pub async fn blocked_names(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT name FROM blocked_names ORDER BY name_key")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    // --- reports ----------------------------------------------------------

    /// Keeps a report, dropping the oldest past [`MAX_REPORTS`]. Returns
    /// its id.
    pub async fn add_report(&self, report: &NewReport<'_>) -> anyhow::Result<i64> {
        let mut tx = self.begin_write().await?;
        let id = sqlx::query(
            "INSERT INTO reports (from_address, about, room, channel, reason, quoted, at,
                                  forward, forward_with_name, hub, forwarded_by)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(report.from)
        .bind(report.about)
        .bind(report.room)
        .bind(report.channel)
        .bind(report.reason)
        .bind(report.quoted)
        .bind(report.at)
        .bind(report.forward)
        .bind(report.forward_with_name)
        .bind(report.hub)
        .bind(report.forwarded_by)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        sqlx::query(
            "DELETE FROM reports WHERE id NOT IN (SELECT id FROM reports ORDER BY id DESC LIMIT ?)",
        )
        .bind(MAX_REPORTS)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Every report kept, oldest first.
    pub async fn reports(&self) -> anyhow::Result<Vec<Report>> {
        let sql = format!("SELECT {REPORT_COLUMNS} FROM reports ORDER BY id");
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(report_from).collect())
    }

    /// One report, if it is still kept.
    pub async fn report(&self, id: i64) -> anyhow::Result<Option<Report>> {
        let sql = format!("SELECT {REPORT_COLUMNS} FROM reports WHERE id = ?");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(report_from))
    }

    /// Notes that a report was passed on to the server of `domain`.
    pub async fn report_passed(&self, id: i64, domain: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE reports SET passed_to = ? WHERE id = ?")
            .bind(domain)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Deletes a report. False if there is none with that id.
    pub async fn dismiss_report(&self, id: i64) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM reports WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reports_are_kept_up_to_the_most_and_dismissed() {
        let db = Db::open_in_memory().await.unwrap();
        for i in 0..MAX_REPORTS + 2 {
            db.add_report(&NewReport {
                from: "kim@example.org",
                about: "sam@example.org",
                room: None,
                channel: None,
                reason: &format!("report {i}"),
                quoted: None,
                hub: None,
                forward: false,
                forward_with_name: false,
                forwarded_by: None,
                at: i,
            })
            .await
            .unwrap();
        }
        let kept = db.reports().await.unwrap();
        assert_eq!(kept.len() as i64, MAX_REPORTS);
        assert_eq!(kept[0].reason, "report 2", "the oldest went");
        assert!(db.dismiss_report(kept[0].id).await.unwrap());
        assert!(!db.dismiss_report(kept[0].id).await.unwrap());
    }

    #[tokio::test]
    async fn blocked_names_compare_as_channel_names_do() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(db.block_name("Lobby").await.unwrap(), Ok(true));
        assert_eq!(db.block_name(" LOBBY ").await.unwrap(), Ok(false));
        assert!(db.block_name("").await.unwrap().is_err());
        assert_eq!(
            db.create_channel("lobby", "example.org", None, None)
                .await
                .unwrap(),
            Err(super::super::BLOCKED_NAME.to_string())
        );
        assert_eq!(db.blocked_names().await.unwrap(), ["Lobby"]);
        assert!(db.unblock_name("lObBy").await.unwrap());
        assert!(
            db.create_channel("lobby", "example.org", None, None)
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
    }
}
