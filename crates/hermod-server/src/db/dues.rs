//! Changes to rooms' encrypted groups that are due ([`hermod_proto::due`]),
//! kept until a commit that carries them out is taken, across restarts.

use hermod_proto::due::{Due, ServerAccountClosure};

use super::Db;

impl Db {
    /// Keeps `due` for `room`, made at `now`, and gives its number in the
    /// room: one never used there before.
    pub async fn add_due(&self, room: &str, due: &Due, now: i64) -> anyhow::Result<u64> {
        let mut tx = self.begin_write().await?;
        let id = Self::insert_due(&mut tx, room, due, now).await?;
        if !matches!(due, Due::History { .. } | Due::Refresh | Due::Rules) {
            self.permits.pause(room);
        }
        tx.commit().await?;
        Ok(u64::try_from(id)?)
    }

    pub(super) async fn insert_due(
        tx: &mut sqlx::SqliteConnection,
        room: &str,
        due: &Due,
        now: i64,
    ) -> anyhow::Result<i64> {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO room_due_ids (room, next) VALUES (?, 2)
             ON CONFLICT (room) DO UPDATE SET next = next + 1
             RETURNING next - 1",
        )
        .bind(room)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO room_dues (room, id, due, made_at) VALUES (?, ?, ?, ?)")
            .bind(room)
            .bind(id)
            .bind(serde_json::to_string(due)?)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        Ok(id)
    }

    /// The dues of `room` not carried out yet, oldest first.
    pub async fn dues(&self, room: &str) -> anyhow::Result<Vec<(u64, Due)>> {
        let rows: Vec<(i64, String)> =
            sqlx::query_as("SELECT id, due FROM room_dues WHERE room = ? ORDER BY id")
                .bind(room)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(id, due)| {
                Some((u64::try_from(id).ok()?, serde_json::from_str(&due).ok()?))
            })
            .collect())
    }

    /// The dues `ids` of `room` are done, or given up: forgotten. Gives
    /// those there were.
    pub async fn dues_done(&self, room: &str, ids: &[u64]) -> anyhow::Result<Vec<(u64, Due)>> {
        let mut done = Vec::new();
        for id in ids {
            let Ok(key) = i64::try_from(*id) else {
                continue;
            };
            let due: Option<String> =
                sqlx::query_scalar("DELETE FROM room_dues WHERE room = ? AND id = ? RETURNING due")
                    .bind(room)
                    .bind(key)
                    .fetch_optional(&self.pool)
                    .await?;
            if let Some(due) = due.and_then(|d| serde_json::from_str(&d).ok()) {
                done.push((*id, due));
            }
        }
        Ok(done)
    }

    /// The rooms of the invite-only channels account `user_id` is a
    /// member of.
    pub async fn member_rooms(&self, user_id: i64) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT room FROM channel_members WHERE user_id = ?")
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Keeps `closure` for its account's directory entry, to be sent to
    /// the hubs this server has live links to unless the account was
    /// `local` to this server.
    pub async fn set_closure(
        &self,
        closure: &ServerAccountClosure,
        local: bool,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO account_closures (address, closure, local) VALUES (?, ?, ?)
             ON CONFLICT (address) DO UPDATE
                SET closure = excluded.closure, local = excluded.local, sent = 0",
        )
        .bind(hermod_proto::account_key(&closure.account))
        .bind(serde_json::to_string(closure)?)
        .bind(local)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The closure of the account at `address` as other servers are
    /// told it: none for an account that was local to this server.
    pub async fn closure_for_remote(
        &self,
        address: &str,
    ) -> anyhow::Result<Option<ServerAccountClosure>> {
        let closure: Option<String> = sqlx::query_scalar(
            "SELECT closure FROM account_closures WHERE address = ? AND local = 0",
        )
        .bind(hermod_proto::account_key(address))
        .fetch_optional(&self.pool)
        .await?;
        Ok(closure.and_then(|c| serde_json::from_str(&c).ok()))
    }

    /// The closures not yet sent to other servers, and marks them sent.
    pub async fn take_unsent_closures(&self) -> anyhow::Result<Vec<ServerAccountClosure>> {
        let closures: Vec<String> = sqlx::query_scalar(
            "UPDATE account_closures SET sent = 1 WHERE sent = 0 AND local = 0 RETURNING closure",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(closures
            .iter()
            .filter_map(|c| serde_json::from_str(c).ok())
            .collect())
    }

    /// The closure of the account at `address`, if its server closed it.
    pub async fn closure(&self, address: &str) -> anyhow::Result<Option<ServerAccountClosure>> {
        let closure: Option<String> =
            sqlx::query_scalar("SELECT closure FROM account_closures WHERE address = ?")
                .bind(hermod_proto::account_key(address))
                .fetch_optional(&self.pool)
                .await?;
        Ok(closure.and_then(|c| serde_json::from_str(&c).ok()))
    }

    /// Forgets the closure of the account at `address`: it is back.
    pub async fn forget_closure(&self, address: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM account_closures WHERE address = ?")
            .bind(hermod_proto::account_key(address))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The rooms with dues not carried out yet.
    pub(crate) async fn rooms_with_dues(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar("SELECT DISTINCT room FROM room_dues")
            .fetch_all(&self.pool)
            .await?)
    }

    /// Something was said in `room` at `now`: fresh keys are due there
    /// when the time comes. A room heard of for the first time counts as
    /// given fresh keys at `now`.
    pub async fn note_said(&self, room: &str, now: i64) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO room_refreshes (room, said, refreshed_at) VALUES (?, 1, ?)
             ON CONFLICT (room) DO UPDATE SET said = 1",
        )
        .bind(room)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The rooms where something was said since their members were last
    /// asked for fresh keys, at least `every` seconds before `now`.
    pub(crate) async fn refreshes_due(&self, now: i64, every: i64) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT room FROM room_refreshes WHERE said = 1 AND refreshed_at + ? <= ?",
        )
        .bind(every)
        .bind(now)
        .fetch_all(&self.pool)
        .await?)
    }

    /// The members of `room` were asked for fresh keys at `now`.
    pub(crate) async fn refreshed(&self, room: &str, now: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE room_refreshes SET said = 0, refreshed_at = ? WHERE room = ?")
            .bind(now)
            .bind(room)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Forgets dues made before `before` that nobody carried out: the
    /// devices that could have are gone, and what called for them is old.
    /// Each room's next number stays, so none is used twice.
    pub(crate) async fn sweep_dues(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM room_dues WHERE made_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        // Rooms where nothing was said for a year are heard of again
        // when something is.
        sqlx::query("DELETE FROM room_refreshes WHERE said = 0 AND refreshed_at < ?")
            .bind(before - 365 * 86_400)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM channel_leavers WHERE left_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Whether account `user_id` is a member of channel `room`, or left
    /// it since `since`: a leave its devices sign is taken from it.
    pub(crate) async fn may_leave(
        &self,
        room: &str,
        user_id: i64,
        since: i64,
    ) -> anyhow::Result<bool> {
        let found = sqlx::query(
            "SELECT 1 FROM channel_members WHERE room = ?1 AND user_id = ?2
             UNION ALL
             SELECT 1 FROM channel_leavers WHERE room = ?1 AND user_id = ?2 AND left_at >= ?3",
        )
        .bind(room)
        .bind(user_id)
        .bind(since)
        .fetch_optional(&self.pool)
        .await?;
        Ok(found.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dues are numbered in their room and never get a number twice;
    /// they stay until they are done.
    #[tokio::test]
    async fn dues_are_numbered_and_kept_until_done() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(db.add_due("r", &Due::Refresh, 10).await.unwrap(), 1);
        assert_eq!(
            db.add_due("r", &Due::Idle { days: 90 }, 11).await.unwrap(),
            2
        );
        assert_eq!(db.add_due("s", &Due::Rules, 12).await.unwrap(), 1);
        assert_eq!(
            db.dues("r").await.unwrap(),
            [(1, Due::Refresh), (2, Due::Idle { days: 90 })]
        );
        assert_eq!(
            db.dues_done("r", &[1, 7]).await.unwrap(),
            [(1, Due::Refresh)]
        );
        assert_eq!(db.dues("r").await.unwrap(), [(2, Due::Idle { days: 90 })]);
        assert_eq!(db.dues_done("r", &[2]).await.unwrap().len(), 1);
        // A number is not used again in the room once it is done.
        assert_eq!(db.add_due("r", &Due::Refresh, 13).await.unwrap(), 3);
        // Old dues nobody carried out are given up.
        db.sweep_dues(13).await.unwrap();
        assert_eq!(db.dues("r").await.unwrap(), [(3, Due::Refresh)]);
        assert!(db.dues("s").await.unwrap().is_empty());
        assert_eq!(db.add_due("s", &Due::Rules, 14).await.unwrap(), 2);
        assert_eq!(db.rooms_with_dues().await.unwrap(), ["r", "s"]);
    }

    /// A leave is taken from a member, and from an account that left
    /// lately, until the sweep forgets that it did.
    #[tokio::test]
    async fn a_leave_is_taken_from_who_was_there() {
        let db = Db::open_in_memory().await.unwrap();
        let ann = 7;
        assert!(!db.may_leave("r", ann, 0).await.unwrap());
        db.note_member("r", ann).await.unwrap();
        assert!(db.may_leave("r", ann, 0).await.unwrap());
        assert!(db.forget_member("r", ann).await.unwrap());
        assert!(db.may_leave("r", ann, 0).await.unwrap());
        assert!(!db.may_leave("s", ann, 0).await.unwrap());
        // Older than the dues kept: not any more.
        db.sweep_dues(crate::history::now() + 10).await.unwrap();
        assert!(!db.may_leave("r", ann, 0).await.unwrap());
    }

    /// A room is due fresh keys once something was said there and the
    /// time has come since the last; not again until something is said.
    #[tokio::test]
    async fn fresh_keys_are_due_where_something_was_said() {
        let db = Db::open_in_memory().await.unwrap();
        db.note_said("r", 100).await.unwrap();
        assert!(db.refreshes_due(150, 60).await.unwrap().is_empty());
        assert_eq!(db.refreshes_due(160, 60).await.unwrap(), ["r"]);
        db.refreshed("r", 160).await.unwrap();
        assert!(db.refreshes_due(1_000, 60).await.unwrap().is_empty());
        db.note_said("r", 1_000).await.unwrap();
        assert_eq!(db.refreshes_due(1_000, 60).await.unwrap(), ["r"]);
    }
}
