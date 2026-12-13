//! What the server's staff keep: who opened which channel lately (its
//! members), accounts kept out of a channel, blocked channel names, and
//! closing a channel altogether. Reports are in `reports.rs`.

use heimdall_proto::moderation::{ChannelState, Level};
use heimdall_proto::{ACTIVE_MEMBER_DAYS, ServerChannel};
use sqlx::Row;

use super::{Db, forget_room, moved_from};

/// The Unix time members who opened a channel before it no longer count.
fn members_since() -> i64 {
    crate::history::now() - i64::from(ACTIVE_MEMBER_DAYS) * 86_400
}

impl Db {
    /// The public and the invite-only channels account `user_id` made
    /// and still has.
    pub async fn channels_made(&self, user_id: i64) -> anyhow::Result<(u32, u32)> {
        let (public, private): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(name), COUNT(*) - COUNT(name) FROM channels WHERE created_by = ?",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        let count = |n: i64| u32::try_from(n).unwrap_or(u32::MAX);
        Ok((count(public), count(private)))
    }

    /// The account's own number of invite-only channels it may have, if
    /// an admin gave it one: 0 is no limit, and none follows the
    /// server's.
    pub async fn private_channels_most(&self, user_id: i64) -> anyhow::Result<Option<u32>> {
        let own: Option<Option<i64>> =
            sqlx::query_scalar("SELECT private_channels_most FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(own.flatten().map(|n| u32::try_from(n).unwrap_or(u32::MAX)))
    }

    /// Gives the account its own number of invite-only channels, or
    /// with none puts it back on the server's.
    pub async fn set_private_channels_most(
        &self,
        user_id: i64,
        most: Option<u32>,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET private_channels_most = ? WHERE id = ?")
            .bind(most.map(i64::from))
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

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

    /// The addresses of the accounts of other servers that opened
    /// channel `room` in the last [`ACTIVE_MEMBER_DAYS`] days.
    pub async fn remote_members_of(&self, room: &str) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT r.address FROM channel_members m JOIN remote_members r ON r.id = -m.user_id
              WHERE m.room = ?1 AND m.user_id < 0 AND m.last_open >= ?2",
        )
        .bind(room)
        .bind(members_since())
        .fetch_all(&self.pool)
        .await?)
    }

    /// The channels another server follows that this server's staff
    /// keep one of that server's accounts out of: by a block from the
    /// one channel, or, for a public channel, by keeping the account
    /// out of public channels.
    pub async fn followed_with_kept_out(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT DISTINCT f.room FROM room_followers f
              WHERE EXISTS (SELECT 1 FROM channel_removals_remote r
                             WHERE r.room = f.room
                               AND substr(r.address, instr(r.address, '@') + 1) = f.domain)
                 OR (EXISTS (SELECT 1 FROM channels c
                              WHERE c.room_id = f.room AND c.name IS NOT NULL)
                     AND EXISTS (SELECT 1 FROM restricted_remote r
                                  WHERE substr(r.address, instr(r.address, '@') + 1) = f.domain))",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// The channel's own number of members it may have, if an admin gave
    /// it one: 0 is no limit, and none follows the server's number for
    /// its kind.
    pub async fn channel_members_most(&self, room: &str) -> anyhow::Result<Option<u32>> {
        let own: Option<Option<i64>> =
            sqlx::query_scalar("SELECT members_most FROM channels WHERE room_id = ?")
                .bind(room)
                .fetch_optional(&self.pool)
                .await?;
        Ok(own.flatten().map(|n| u32::try_from(n).unwrap_or(u32::MAX)))
    }

    /// Gives the channel in `room` its own number of members, or with
    /// none puts it back on the server's. False if there is no such
    /// channel.
    pub async fn set_channel_members_most(
        &self,
        room: &str,
        most: Option<u32>,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query("UPDATE channels SET members_most = ? WHERE room_id = ?")
            .bind(most.map(i64::from))
            .bind(room)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Forgets that account `user_id` is a member of channel `room`:
    /// it left, and its place is free. True if it was one.
    pub async fn forget_member(&self, room: &str, user_id: i64) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM channel_members WHERE room = ? AND user_id = ?")
            .bind(room)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Forgets the members of channel `room` whose address `allowed`
    /// says no to: the channel's rules ban them, and a banned account
    /// holds no place. `domain` is this server's, for the addresses of
    /// its own accounts. Says how many went.
    pub async fn forget_members(
        &self,
        room: &str,
        domain: &str,
        allowed: &(dyn Fn(&str) -> bool + Sync),
    ) -> anyhow::Result<u64> {
        let rows = sqlx::query(
            "SELECT m.user_id, u.username, r.address
               FROM channel_members m
               LEFT JOIN users u ON u.id = m.user_id
               LEFT JOIN remote_members r ON r.id = -m.user_id
              WHERE m.room = ?",
        )
        .bind(room)
        .fetch_all(&self.pool)
        .await?;
        let mut gone = 0;
        for row in rows {
            let user_id: i64 = row.get("user_id");
            let address = if user_id > 0 {
                row.get::<Option<String>, _>("username")
                    .map(|name| heimdall_proto::address_key(&name, domain))
            } else {
                row.get::<Option<String>, _>("address")
            };
            let Some(address) = address.filter(|address| !allowed(address)) else {
                continue;
            };
            // A ticket ends with its maker's place.
            self.revoke_tickets_of(room, &address).await?;
            if self.forget_member(room, user_id).await? {
                gone += 1;
            }
        }
        Ok(gone)
    }

    /// How many accounts of the server `domain`, another than this one,
    /// opened channel `room` in the last [`ACTIVE_MEMBER_DAYS`] days:
    /// what counts against that server's share of the channel's places.
    pub async fn members_of_server(&self, room: &str, domain: &str) -> anyhow::Result<u32> {
        let members: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM channel_members m
               JOIN remote_members r ON r.id = -m.user_id
              WHERE m.room = ?1 AND m.user_id < 0 AND m.last_open >= ?2
                AND lower(substr(r.address, instr(r.address, '@') + 1)) = ?3",
        )
        .bind(room)
        .bind(members_since())
        .bind(domain.to_lowercase())
        .fetch_one(&self.pool)
        .await?;
        Ok(u32::try_from(members).unwrap_or(u32::MAX))
    }

    /// How many accounts opened channel `room` in the last
    /// [`ACTIVE_MEMBER_DAYS`] days, and whether `user_id` is one of them.
    /// An account this server's staff block from the channel holds no
    /// place while it is blocked.
    pub async fn member_status(&self, room: &str, user_id: i64) -> anyhow::Result<(u32, bool)> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS members, COALESCE(SUM(m.user_id = ?2), 0) AS me
               FROM channel_members m
               LEFT JOIN remote_members r ON r.id = -m.user_id
              WHERE m.room = ?1 AND m.last_open >= ?3
                AND NOT EXISTS (SELECT 1 FROM channel_removals x
                                 WHERE x.room = m.room AND x.user_id = m.user_id)
                AND NOT EXISTS (SELECT 1 FROM channel_removals_remote x
                                 WHERE x.room = m.room AND x.address = r.address)",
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

    /// Keeps the account of another server with the address `address`
    /// out of channel `room`. False if it was already.
    pub async fn remove_remote_from_channel(
        &self,
        room: &str,
        address: &str,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "INSERT OR IGNORE INTO channel_removals_remote (room, address) VALUES (?, ?)",
        )
        .bind(room)
        .bind(heimdall_proto::account_key(address))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Lets that account into channel `room` again. False if it was
    /// not kept out.
    pub async fn allow_remote_in_channel(&self, room: &str, address: &str) -> anyhow::Result<bool> {
        let done =
            sqlx::query("DELETE FROM channel_removals_remote WHERE room = ? AND address = ?")
                .bind(room)
                .bind(heimdall_proto::account_key(address))
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Whether the account of another server with the address
    /// `address` is kept out of `room`.
    pub async fn remote_removed_from(&self, room: &str, address: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channel_removals_remote WHERE room = ? AND address = ?)",
        )
        .bind(room)
        .bind(heimdall_proto::account_key(address))
        .fetch_one(&self.pool)
        .await?)
    }

    /// Everyone the staff keep out of a channel: the room with the id
    /// of an account of this server, and the room with the address of
    /// an account of another.
    #[allow(clippy::type_complexity)]
    pub async fn channel_removals(
        &self,
    ) -> anyhow::Result<(Vec<(String, i64)>, Vec<(String, String)>)> {
        let local = sqlx::query("SELECT room, user_id FROM channel_removals")
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(|r| (r.get("room"), r.get("user_id")))
            .collect();
        let remote = sqlx::query("SELECT room, address FROM channel_removals_remote")
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(|r| (r.get("room"), r.get("address")))
            .collect();
        Ok((local, remote))
    }

    // --- suspended channels ----------------------------------------------

    /// Suspends the channel in `room`, or lifts that. False if it was
    /// so already, or `room` is no channel's.
    pub async fn set_channel_suspended(&self, room: &str, on: bool) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE channels SET suspended_at = CASE WHEN ?2 THEN unixepoch() ELSE 0 END
              WHERE room_id = ?1 AND (suspended_at != 0) != ?2",
        )
        .bind(room)
        .bind(on)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Whether the channel in `room` is suspended.
    pub async fn channel_suspended(&self, room: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channels WHERE room_id = ? AND suspended_at != 0)",
        )
        .bind(room)
        .fetch_one(&self.pool)
        .await?)
    }

    /// The rooms of the channels that are suspended.
    pub async fn suspended_rooms(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT room_id FROM channels WHERE room_id IS NOT NULL AND suspended_at != 0",
        )
        .fetch_all(&self.pool)
        .await?)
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
            "SELECT c.room_id, c.name, c.created_at, c.state, c.suspended_at, c.members_most,
                    (SELECT COUNT(*) FROM channel_members m
                      WHERE m.room = c.room_id AND m.last_open >= ?) AS members
               FROM channels c WHERE c.room_id IS NOT NULL ORDER BY c.name IS NULL, c.name, c.created_at",
        )
        .bind(members_since())
        .fetch_all(&self.pool)
        .await?;
        // Accounts of this server by name, then those of other servers
        // by address.
        let removals = sqlx::query(
            "SELECT room, username FROM
               (SELECT r.room AS room, u.username AS username, 0 AS remote
                  FROM channel_removals r JOIN users u ON u.id = r.user_id
                UNION ALL
                SELECT room, address, 1 FROM channel_removals_remote)
              ORDER BY remote, username",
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
                    members_most: r
                        .get::<Option<i64>, _>("members_most")
                        .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
                    removed,
                    suspended: r.get::<i64, _>("suspended_at") != 0,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A place in a channel is given up when its holder leaves, when
    /// the channel's rules ban them, and for as long as this server's
    /// staff block them from the channel. The accounts of each other
    /// server are counted apart.
    #[tokio::test]
    async fn a_members_place_is_given_up() {
        let db = Db::open_in_memory().await.unwrap();
        let mut local = Vec::new();
        for name in ["Kim", "Sam", "Ana"] {
            local.push(db.create_user(name, "a long password").await.unwrap().id);
        }
        let mut remote = Vec::new();
        for address in ["bo@example.net", "eve@example.net", "dan@example.com"] {
            remote.push(
                -db.remote_member(address, 1, || true)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        for id in local.iter().chain(&remote) {
            db.note_member("room", *id).await.unwrap();
        }
        let members = |db: Db| async move { db.member_status("room", 0).await.unwrap().0 };
        assert_eq!(members(db.clone()).await, 6);
        assert_eq!(
            db.members_of_server("room", "Example.NET").await.unwrap(),
            2
        );
        assert_eq!(
            db.members_of_server("room", "example.com").await.unwrap(),
            1
        );
        assert_eq!(
            db.members_of_server("room", "example.org").await.unwrap(),
            0
        );
        assert_eq!(
            db.members_of_server("other", "example.net").await.unwrap(),
            0
        );

        // Sam leaves for good.
        assert!(db.forget_member("room", local[1]).await.unwrap());
        assert!(!db.forget_member("room", local[1]).await.unwrap());
        assert_eq!(members(db.clone()).await, 5);
        assert_eq!(
            db.member_status("room", local[1]).await.unwrap(),
            (5, false)
        );
        assert_eq!(db.member_status("room", local[0]).await.unwrap(), (5, true));

        // The staff block Ana and Bo from the channel: neither holds a
        // place meanwhile, and both do again when let back in.
        assert!(db.remove_from_channel("room", local[2]).await.unwrap());
        assert!(
            db.remove_remote_from_channel("room", "Bo@Example.net")
                .await
                .unwrap()
        );
        assert_eq!(members(db.clone()).await, 3);
        assert!(db.allow_in_channel("room", local[2]).await.unwrap());
        assert!(
            db.allow_remote_in_channel("room", "bo@example.net")
                .await
                .unwrap()
        );
        assert_eq!(members(db.clone()).await, 5);

        // The channel's rules ban Kim and all of example.net.
        let gone = db
            .forget_members("room", "example.org", &|address| {
                address != "kim@example.org" && !address.ends_with("@example.net")
            })
            .await
            .unwrap();
        assert_eq!(gone, 3);
        assert_eq!(members(db.clone()).await, 2);
        assert_eq!(
            db.members_of_server("room", "example.net").await.unwrap(),
            0
        );
        assert!(db.is_member("room", local[2]).await.unwrap());
        assert!(!db.is_member("room", local[0]).await.unwrap());
        assert!(!db.is_member("room", remote[0]).await.unwrap());
        assert!(db.is_member("room", remote[2]).await.unwrap());
    }

    #[tokio::test]
    async fn blocked_names_compare_as_channel_names_do() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(db.block_name("Lobby").await.unwrap(), Ok(true));
        assert_eq!(db.block_name(" LOBBY ").await.unwrap(), Ok(false));
        assert!(db.block_name("").await.unwrap().is_err());
        assert_eq!(
            db.create_channel(
                "lobby",
                "example.org",
                None,
                None,
                heimdall_proto::Reach::Local
            )
            .await
            .unwrap(),
            Err(super::super::BLOCKED_NAME.to_string())
        );
        assert_eq!(db.blocked_names().await.unwrap(), ["Lobby"]);
        assert!(db.unblock_name("lObBy").await.unwrap());
        assert!(
            db.create_channel(
                "lobby",
                "example.org",
                None,
                None,
                heimdall_proto::Reach::Local
            )
            .await
            .unwrap()
            .unwrap()
            .is_some()
        );
    }

    /// The accounts of other servers that the staff kept out before
    /// they were kept by the form addresses are compared in are found
    /// again after the update: a name with a wide letter was written
    /// down in lower case, which is not that form. Two spellings of one
    /// account become one row, and the rewrite is done once.
    #[tokio::test]
    async fn old_blocks_of_other_servers_accounts_are_found_after_the_update() {
        let db = Db::open_at_migration(45).await.unwrap();
        // As a server of before wrote them: `to_lowercase`.
        let wide = "\u{ff4b}\u{ff49}\u{ff4d}@b.example";
        let composed = "ame\u{301}lie@b.example";
        assert_ne!(heimdall_proto::account_key(wide), wide);
        assert_ne!(heimdall_proto::account_key(composed), composed);
        for (address, at) in [(wide, 10), ("kim@b.example", 20), ("sam@b.example", 30)] {
            sqlx::query("INSERT INTO restricted_remote (address, at) VALUES (?, ?)")
                .bind(address)
                .bind(at)
                .execute(&db.pool)
                .await
                .unwrap();
        }
        for (room, address) in [("den", composed), ("den", "sam@b.example"), ("cave", wide)] {
            sqlx::query("INSERT INTO channel_removals_remote (room, address, at) VALUES (?, ?, 5)")
                .bind(room)
                .bind(address)
                .execute(&db.pool)
                .await
                .unwrap();
        }
        db.migrate().await.unwrap();

        // One row for Kim, with the time of the row that was there in
        // the new form already, and Sam's as it was.
        assert_eq!(
            db.restricted_remote().await.unwrap(),
            ["kim@b.example", "sam@b.example"]
        );
        assert!(db.is_restricted_remote("Kim@B.example").await.unwrap());
        assert!(db.is_restricted_remote(wide).await.unwrap());
        let at: i64 =
            sqlx::query_scalar("SELECT at FROM restricted_remote WHERE address = 'kim@b.example'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(at, 20);
        assert!(
            db.remote_removed_from("den", "Am\u{e9}lie@b.example")
                .await
                .unwrap()
        );
        assert!(
            db.remote_removed_from("den", "sam@b.example")
                .await
                .unwrap()
        );
        assert!(
            db.remote_removed_from("cave", "kim@b.example")
                .await
                .unwrap()
        );
        assert!(
            !db.remote_removed_from("den", "kim@b.example")
                .await
                .unwrap()
        );
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM channel_removals_remote")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(rows, 3);

        // Done once: a row written the old way afterward is left alone,
        // which shows the rewrite did not run again.
        let due: i64 = sqlx::query_scalar("SELECT count(*) FROM rewrites_due")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(due, 0);
        sqlx::query("INSERT INTO restricted_remote (address, at) VALUES (?, 40)")
            .bind(wide)
            .execute(&db.pool)
            .await
            .unwrap();
        db.migrate().await.unwrap();
        assert_eq!(db.restricted_remote().await.unwrap().len(), 3);
    }
}
