//! Changes to rooms' encrypted groups that are due ([`hermod_proto::due`]),
//! kept until a commit that carries them out is taken, across restarts.

use hermod_proto::due::Due;

use super::Db;

impl Db {
    /// Keeps `due` for `room`, made at `now`, and gives its number in the
    /// room: one never used there before.
    pub async fn add_due(&self, room: &str, due: &Due, now: i64) -> anyhow::Result<u64> {
        let mut tx = self.begin_write().await?;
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
        tx.commit().await?;
        Ok(u64::try_from(id)?)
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

    /// Forgets dues made before `before` that nobody carried out: the
    /// devices that could have are gone, and what called for them is old.
    /// Each room's next number stays, so none is used twice.
    pub(crate) async fn sweep_dues(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM room_dues WHERE made_at < ?")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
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
    }
}
