//! Guest passes: members of an invite-only channel whose membership
//! ends, and the move to a new key that is due once one has left. And
//! the members who joined with a listen-only ticket.

use heimdall_proto::{GUEST_KEY_MOVE_SECONDS, GuestAccept, GuestInfo, address_key};
use sqlx::Row;

use super::Db;

/// How long after telling a channel's admins that a move to a new key
/// is due they are told again, if it has not moved, in seconds.
const TELL_AGAIN_SECONDS: i64 = 300;

/// A guest of a channel: the account's number (negative for an account
/// of another server), its address, and when its pass ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guest {
    pub room: String,
    pub user_id: i64,
    pub address: String,
    pub until: i64,
    /// What the guest's device signed to join, if it is kept.
    pub accept: Option<GuestAccept>,
}

impl Db {
    /// Makes member `user_id` of `room` a guest until `until`, and keeps
    /// what the guest's device signed to join.
    pub async fn set_guest(
        &self,
        room: &str,
        user_id: i64,
        until: i64,
        accept: Option<&GuestAccept>,
    ) -> anyhow::Result<()> {
        let accept = accept.map(serde_json::to_string).transpose()?;
        sqlx::query(
            "UPDATE channel_members SET guest_until = ?, guest_accept = ?
              WHERE room = ? AND user_id = ?",
        )
        .bind(until)
        .bind(accept)
        .bind(room)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Whether member `user_id` of `room` is a guest: its time there ends.
    pub async fn is_guest(&self, room: &str, user_id: i64) -> anyhow::Result<bool> {
        let found: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM channel_members
              WHERE room = ? AND user_id = ? AND guest_until IS NOT NULL",
        )
        .bind(room)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(found.is_some())
    }

    /// The guests of `room`, or of every room: those whose passes ended
    /// by `over_by`, if it is given. `domain` is this server's, for the
    /// addresses of its own accounts.
    pub async fn guests(
        &self,
        room: Option<&str>,
        over_by: Option<i64>,
        domain: &str,
    ) -> anyhow::Result<Vec<Guest>> {
        let rows = sqlx::query(
            "SELECT m.room, m.user_id, m.guest_until, m.guest_accept, u.username, r.address
               FROM channel_members m
               LEFT JOIN users u ON u.id = m.user_id
               LEFT JOIN remote_members r ON r.id = -m.user_id
              WHERE m.guest_until IS NOT NULL
                AND (?1 IS NULL OR m.room = ?1)
                AND (?2 IS NULL OR m.guest_until <= ?2)
              ORDER BY m.guest_until, m.user_id",
        )
        .bind(room)
        .bind(over_by)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let user_id: i64 = row.get("user_id");
                let address = if user_id > 0 {
                    address_key(&row.get::<Option<String>, _>("username")?, domain)
                } else {
                    row.get::<Option<String>, _>("address")?
                };
                Some(Guest {
                    room: row.get("room"),
                    user_id,
                    address,
                    until: row.get("guest_until"),
                    accept: row
                        .get::<Option<String>, _>("guest_accept")
                        .and_then(|json| serde_json::from_str(&json).ok()),
                })
            })
            .collect())
    }

    /// The guests of `room` as its members are told of them.
    pub async fn guest_infos(&self, room: &str, domain: &str) -> anyhow::Result<Vec<GuestInfo>> {
        Ok(self
            .guests(Some(room), None, domain)
            .await?
            .into_iter()
            .map(|g| GuestInfo {
                address: g.address,
                until: u64::try_from(g.until).unwrap_or(0),
                accept: g.accept,
            })
            .collect())
    }

    /// Ends the membership of guest `user_id` of `room`, if its pass is
    /// over by `now`, and notes that the channel is due a move to a new
    /// key: the guest still holds the one it has. False if the account
    /// is no guest whose pass is over.
    pub async fn end_guest(&self, room: &str, user_id: i64, now: i64) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let ended = sqlx::query(
            "DELETE FROM channel_members
              WHERE room = ? AND user_id = ? AND guest_until IS NOT NULL AND guest_until <= ?",
        )
        .bind(room)
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if ended {
            sqlx::query(
                "INSERT INTO guest_key_moves (room, due) VALUES (?, 1)
                 ON CONFLICT (room) DO UPDATE SET due = 1",
            )
            .bind(room)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(ended)
    }

    /// Makes guest `user_id` of `room` a member whose time does not
    /// end. False if the account is no guest of it.
    pub async fn keep_guest(&self, room: &str, user_id: i64) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE channel_members SET guest_until = NULL, guest_accept = NULL
              WHERE room = ? AND user_id = ? AND guest_until IS NOT NULL",
        )
        .bind(room)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Notes that member `user_id` of `room` joined with a listen-only
    /// ticket, or forgets it. Says whether that changed anything.
    pub async fn set_listener(&self, room: &str, user_id: i64, on: bool) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE channel_members SET listener = ?1
              WHERE room = ?2 AND user_id = ?3 AND listener != ?1",
        )
        .bind(on)
        .bind(room)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The members of `room` who joined with a listen-only ticket: each
    /// one's number and address. `domain` is this server's, for the
    /// addresses of its own accounts.
    pub async fn ticket_listeners(
        &self,
        room: &str,
        domain: &str,
    ) -> anyhow::Result<Vec<(i64, String)>> {
        let rows = sqlx::query(
            "SELECT m.user_id, u.username, r.address
               FROM channel_members m
               LEFT JOIN users u ON u.id = m.user_id
               LEFT JOIN remote_members r ON r.id = -m.user_id
              WHERE m.room = ? AND m.listener = 1
              ORDER BY m.user_id",
        )
        .bind(room)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let user_id: i64 = row.get("user_id");
                let address = if user_id > 0 {
                    address_key(&row.get::<Option<String>, _>("username")?, domain)
                } else {
                    row.get::<Option<String>, _>("address")?
                };
                Some((user_id, address))
            })
            .collect())
    }

    /// Whether `room` is due a move to a new key at `now`: a guest left
    /// since its key last moved, and that was long enough ago.
    pub async fn key_move_due(&self, room: &str, now: i64) -> anyhow::Result<bool> {
        let due = sqlx::query(
            "SELECT 1 FROM guest_key_moves WHERE room = ? AND due = 1 AND moved_at + ? <= ?",
        )
        .bind(room)
        .bind(GUEST_KEY_MOVE_SECONDS as i64)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(due.is_some())
    }

    /// The rooms that are due a move to a new key at `now`, and whose
    /// admins were not told lately.
    pub async fn key_moves_to_tell(&self, now: i64) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT room FROM guest_key_moves
              WHERE due = 1 AND moved_at + ?1 <= ?2 AND told_at + ?3 <= ?2",
        )
        .bind(GUEST_KEY_MOVE_SECONDS as i64)
        .bind(now)
        .bind(TELL_AGAIN_SECONDS)
        .fetch_all(&self.pool)
        .await?)
    }

    /// The admins of `room` were told at `now` that a move is due.
    pub async fn told_key_move(&self, room: &str, now: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE guest_key_moves SET told_at = ? WHERE room = ?")
            .bind(now)
            .bind(room)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Forgets the key moves of rooms that are no channel any more.
    pub(crate) async fn sweep_key_moves(&self) -> anyhow::Result<()> {
        sqlx::query(
            "DELETE FROM guest_key_moves
              WHERE room NOT IN (SELECT room_id FROM channels WHERE room_id IS NOT NULL)",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> Db {
        Db::open_in_memory().await.unwrap()
    }

    #[tokio::test]
    async fn a_guest_ends_on_time_and_leaves_a_key_move_due() {
        let db = db().await;
        let kim = db.create_user("Kim", "kim password").await.unwrap().id;
        let sam = db.create_user("Sam", "sam password").await.unwrap().id;
        for user in [kim, sam] {
            db.note_member("r", user).await.unwrap();
        }
        // Nobody is a guest until a pass makes one.
        assert!(
            db.guests(None, None, "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        db.set_guest("r", sam, 1_000_000, None).await.unwrap();
        let guests = db.guests(Some("r"), None, "example.org").await.unwrap();
        assert_eq!(
            guests,
            [Guest {
                room: "r".into(),
                user_id: sam,
                address: "sam@example.org".into(),
                until: 1_000_000,
                accept: None,
            }]
        );
        assert_eq!(
            db.guest_infos("r", "example.org").await.unwrap(),
            [GuestInfo {
                address: "sam@example.org".into(),
                until: 1_000_000,
                accept: None,
            }]
        );
        // Not over before its time, and a member who is no guest never.
        assert!(
            db.guests(None, Some(999_999), "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!db.end_guest("r", sam, 999_999).await.unwrap());
        assert!(!db.end_guest("r", kim, 5_000_000).await.unwrap());
        assert!(!db.key_move_due("r", 10_000_000).await.unwrap());
        assert_eq!(
            db.guests(None, Some(1_000_000), "example.org")
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(db.end_guest("r", sam, 1_000_000).await.unwrap());
        assert!(!db.is_member("r", sam).await.unwrap());
        assert!(db.is_member("r", kim).await.unwrap());
        assert!(!db.end_guest("r", sam, 1_000_000).await.unwrap());
        // The key has never moved, so a move is due at once, and the
        // admins are told again only after a while.
        assert!(db.key_move_due("r", 1_000_000).await.unwrap());
        assert_eq!(db.key_moves_to_tell(1_000_000).await.unwrap(), ["r"]);
        db.told_key_move("r", 1_000_000).await.unwrap();
        assert!(
            db.key_moves_to_tell(1_000_000 + TELL_AGAIN_SECONDS - 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            db.key_moves_to_tell(1_000_000 + TELL_AGAIN_SECONDS)
                .await
                .unwrap(),
            ["r"]
        );
    }

    /// Guests who leave within an hour of the key's last move are
    /// covered by one move, once the hour is over.
    #[tokio::test]
    async fn key_moves_come_an_hour_apart_at_the_least() {
        let db = db().await;
        let sam = db.create_user("Sam", "sam password").await.unwrap().id;
        let ana = db.create_user("Ana", "ana password").await.unwrap().id;
        for (user, until) in [(sam, 1_100), (ana, 2_000)] {
            db.note_member("r", user).await.unwrap();
            db.set_guest("r", user, until, None).await.unwrap();
        }
        // The key moved at 1000.
        sqlx::query("INSERT INTO guest_key_moves (room, due, moved_at) VALUES ('r', 0, 1000)")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(!db.key_move_due("r", 9_000).await.unwrap());
        // Two guests leave after it, and no move is due before 4600.
        assert!(db.end_guest("r", sam, 1_100).await.unwrap());
        assert!(db.end_guest("r", ana, 2_000).await.unwrap());
        let hour = GUEST_KEY_MOVE_SECONDS as i64;
        assert!(!db.key_move_due("r", 1_000 + hour - 1).await.unwrap());
        assert!(
            db.key_moves_to_tell(1_000 + hour - 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(db.key_move_due("r", 1_000 + hour).await.unwrap());
        assert_eq!(db.key_moves_to_tell(1_000 + hour).await.unwrap(), ["r"]);
        // A room that is no channel is forgotten.
        db.sweep_key_moves().await.unwrap();
        assert!(!db.key_move_due("r", 1_000 + hour).await.unwrap());
    }

    #[tokio::test]
    async fn those_who_joined_with_a_listen_only_ticket_are_kept_with_the_members() {
        let db = db().await;
        let kim = db.create_user("Kim", "kim password").await.unwrap().id;
        let sam = db.create_user("Sam", "sam password").await.unwrap().id;
        for user in [kim, sam] {
            db.note_member("r", user).await.unwrap();
        }
        assert!(
            db.ticket_listeners("r", "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(db.set_listener("r", sam, true).await.unwrap());
        assert!(!db.set_listener("r", sam, true).await.unwrap());
        // Opening the channel again changes nothing of it.
        db.note_member("r", sam).await.unwrap();
        assert_eq!(
            db.ticket_listeners("r", "example.org").await.unwrap(),
            [(sam, "sam@example.org".to_string())]
        );
        assert!(
            db.ticket_listeners("other", "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(db.set_listener("r", sam, false).await.unwrap());
        assert!(!db.set_listener("r", sam, false).await.unwrap());
        assert!(
            db.ticket_listeners("r", "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        // Nobody who is no member.
        assert!(!db.set_listener("other", sam, true).await.unwrap());
    }

    #[tokio::test]
    async fn a_kept_guest_is_a_member_whose_time_does_not_end() {
        let db = db().await;
        let sam = db.create_user("Sam", "sam password").await.unwrap().id;
        db.note_member("r", sam).await.unwrap();
        assert!(!db.keep_guest("r", sam).await.unwrap());
        db.set_guest("r", sam, 1_000_000, None).await.unwrap();
        assert!(db.keep_guest("r", sam).await.unwrap());
        assert!(
            db.guests(None, None, "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!db.end_guest("r", sam, 5_000_000).await.unwrap());
        assert!(db.is_member("r", sam).await.unwrap());
        // Opening the channel again leaves a guest a guest.
        db.set_guest("r", sam, 2_000_000, None).await.unwrap();
        db.note_member("r", sam).await.unwrap();
        assert_eq!(db.guests(None, None, "example.org").await.unwrap().len(), 1);
    }
}
