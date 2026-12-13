//! Guest passes: members of an invite-only channel whose membership
//! ends, and the move to a new key that is due once one has left. And
//! the members who joined with a listen-only ticket.

use heimdall_proto::{GUEST_KEY_MOVE_SECONDS, GuestInfo, JoinAccept, TicketRecord, address_key};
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
    pub accept: Option<JoinAccept>,
}

impl Db {
    /// Makes member `user_id` of `room` a guest until `until`.
    pub async fn set_guest(&self, room: &str, user_id: i64, until: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE channel_members SET guest_until = ? WHERE room = ? AND user_id = ?")
            .bind(until)
            .bind(room)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Makes account `user_id` a member of `room` that joined with a
    /// ticket, in one statement: with what its device signed to join
    /// and the ticket as its maker signed it, as a guest until
    /// `guest_until` if the ticket is a guest pass, and as a Listener
    /// if the ticket is listen-only. Nothing between can so leave a
    /// member without the end of its pass or without listen-only.
    pub async fn join_with_ticket(
        &self,
        room: &str,
        user_id: i64,
        accept: &JoinAccept,
        ticket: Option<&TicketRecord>,
        guest_until: Option<i64>,
        listener: bool,
    ) -> anyhow::Result<()> {
        let ticket = ticket.map(serde_json::to_string).transpose()?;
        sqlx::query(
            "INSERT INTO channel_members
                 (room, user_id, last_open, join_accept, join_ticket, guest_until, listener)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (room, user_id) DO UPDATE
                SET last_open = ?3, join_accept = ?4, join_ticket = ?5,
                    guest_until = COALESCE(?6, guest_until),
                    listener = MAX(listener, ?7)",
        )
        .bind(room)
        .bind(user_id)
        .bind(crate::history::now())
        .bind(serde_json::to_string(accept)?)
        .bind(ticket)
        .bind(guest_until)
        .bind(listener)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// What the device of member `user_id` of `room` signed to join
    /// with a ticket, and that ticket as its maker signed it, if the
    /// account joined with one.
    pub async fn join_of(
        &self,
        room: &str,
        user_id: i64,
    ) -> anyhow::Result<Option<(JoinAccept, Option<TicketRecord>)>> {
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT join_accept, join_ticket FROM channel_members WHERE room = ? AND user_id = ?",
        )
        .bind(room)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(|(accept, ticket)| {
            let accept = serde_json::from_str(&accept?).ok()?;
            Some((
                accept,
                ticket.and_then(|json| serde_json::from_str(&json).ok()),
            ))
        }))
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
            "SELECT m.room, m.user_id, m.guest_until, m.join_accept, u.username, r.address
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
                        .get::<Option<String>, _>("join_accept")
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
            "UPDATE channel_members SET guest_until = NULL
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
    /// one's number, its address, and what its device signed to join.
    /// `domain` is this server's, for the addresses of its own
    /// accounts.
    pub async fn ticket_listeners(
        &self,
        room: &str,
        domain: &str,
    ) -> anyhow::Result<Vec<(i64, String, Option<JoinAccept>)>> {
        let rows = sqlx::query(
            "SELECT m.user_id, m.join_accept, u.username, r.address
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
                let accept = row
                    .get::<Option<String>, _>("join_accept")
                    .and_then(|json| serde_json::from_str(&json).ok());
                Some((user_id, address, accept))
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

    /// A join with a ticket writes the membership, what the device
    /// signed, the end of a guest pass and listen-only at once. A
    /// later join with a ticket that is neither takes neither away.
    #[tokio::test]
    async fn a_ticket_join_is_written_at_once() {
        let db = db().await;
        let sam = db.create_user("Sam", "sam password").await.unwrap().id;
        let accept = JoinAccept {
            address: "sam@example.org".into(),
            ticket: vec![1; 32],
            seconds: 3600,
            listener: true,
            at: 1_000,
            signature: vec![2; 64],
            proof: vec![5; 64],
        };
        assert!(!db.is_member("r", sam).await.unwrap());
        db.join_with_ticket("r", sam, &accept, None, Some(4_600), true)
            .await
            .unwrap();
        assert!(db.is_member("r", sam).await.unwrap());
        assert_eq!(db.join_of("r", sam).await.unwrap(), Some((accept, None)));
        let guests = db.guests(Some("r"), None, "example.org").await.unwrap();
        assert_eq!(guests.len(), 1);
        assert_eq!((guests[0].user_id, guests[0].until), (sam, 4_600));
        let listeners = db.ticket_listeners("r", "example.org").await.unwrap();
        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].0, sam);
        // Again with a plain ticket: the new signature is kept, and the
        // pass and listen-only stand until the staff lift them.
        let plain = JoinAccept {
            address: "sam@example.org".into(),
            ticket: vec![3; 32],
            seconds: 0,
            listener: false,
            at: 2_000,
            signature: vec![4; 64],
            proof: vec![6; 64],
        };
        db.join_with_ticket("r", sam, &plain, None, None, false)
            .await
            .unwrap();
        assert_eq!(db.join_of("r", sam).await.unwrap(), Some((plain, None)));
        assert_eq!(
            db.guests(Some("r"), None, "example.org").await.unwrap()[0].until,
            4_600
        );
        assert_eq!(
            db.ticket_listeners("r", "example.org").await.unwrap().len(),
            1
        );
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
        db.set_guest("r", sam, 1_000_000).await.unwrap();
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
            db.set_guest("r", user, until).await.unwrap();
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
            [(sam, "sam@example.org".to_string(), None)]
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
        db.set_guest("r", sam, 1_000_000).await.unwrap();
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
        db.set_guest("r", sam, 2_000_000).await.unwrap();
        db.note_member("r", sam).await.unwrap();
        assert_eq!(db.guests(None, None, "example.org").await.unwrap().len(), 1);
    }

    /// Guests and ticket Listeners from before their devices signed
    /// for the ticket are put out by the migration that brings the
    /// signatures in: no member's device would take such a guest out of
    /// the encrypted group, or hold such a Listener to listening. The
    /// channels' tickets of before go too. Members, those who signed,
    /// and the tickets that are no channel's stay.
    #[tokio::test]
    async fn who_joined_with_a_ticket_and_signed_for_nothing_is_put_out_once() {
        let db = Db::open_at_migration(42).await.unwrap();
        let mut ids = Vec::new();
        // Written as accounts were at that migration: the program
        // makes them with columns that came later.
        for name in ["Kim", "Sam", "Ana", "Bo", "Eve"] {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO users (username, name_key, opaque_record)
                 VALUES (?, ?, x'00') RETURNING id",
            )
            .bind(name)
            .bind(heimdall_proto::user_key(name))
            .fetch_one(&db.pool)
            .await
            .unwrap();
            ids.push(id);
        }
        let [kim, sam, ana, bo, eve] = ids[..] else {
            unreachable!()
        };
        let member = |room: &'static str,
                      user: i64,
                      guest: Option<i64>,
                      listener: bool,
                      accept: Option<&'static str>| {
            let db = db.clone();
            async move {
                sqlx::query(
                    "INSERT INTO channel_members
                            (room, user_id, last_open, guest_until, listener, guest_accept)
                     VALUES (?, ?, 1, ?, ?, ?)",
                )
                .bind(room)
                .bind(user)
                .bind(guest)
                .bind(listener)
                .bind(accept)
                .execute(&db.pool)
                .await
                .unwrap();
            }
        };
        // Kim is a member. Sam is a guest who signed for nothing, Ana
        // one who signed. Bo joined to listen and signed for nothing.
        // Eve is a guest of another channel, unsigned too.
        member("r", kim, None, false, None).await;
        member("r", sam, Some(2_000_000_000), false, None).await;
        member("r", ana, Some(2_000_000_000), false, Some("{}")).await;
        member("r", bo, None, true, None).await;
        member("other", eve, Some(2_000_000_000), false, None).await;
        for (room, hash) in [("r", 1u8), ("pair", 2), ("contact:7", 3)] {
            sqlx::query(
                "INSERT INTO join_tickets (room, hash, maker, created_at) VALUES (?, ?, 'kim@example.org', 1)",
            )
            .bind(room)
            .bind(vec![hash; 32])
            .execute(&db.pool)
            .await
            .unwrap();
        }

        db.migrate().await.unwrap();

        let left: Vec<(String, i64)> =
            sqlx::query_as("SELECT room, user_id FROM channel_members ORDER BY room, user_id")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        assert_eq!(left, [("r".to_string(), kim), ("r".to_string(), ana)]);
        // A guest who left still holds the key: both channels are due a
        // move to a new one.
        let now = 3_000_000_000;
        assert!(db.key_move_due("r", now).await.unwrap());
        assert!(db.key_move_due("other", now).await.unwrap());
        let tickets: Vec<String> =
            sqlx::query_scalar("SELECT room FROM join_tickets ORDER BY room")
                .fetch_all(&db.pool)
                .await
                .unwrap();
        assert_eq!(tickets, ["contact:7", "pair"]);
        // Run again, as at every start, it does nothing more.
        db.migrate().await.unwrap();
    }
}
