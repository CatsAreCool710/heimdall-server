//! Join tickets: what lets a new member into an invite-only channel,
//! with its key. The table has a ticket's hash and never the ticket.

use heimdall_proto::{JoinTicket, MOST_JOIN_TICKETS, TicketInfo, TicketRefusal};
use sqlx::Row;
use subtle::ConstantTimeEq;

use super::Db;

/// Days a ticket that ended is kept, so that someone who comes with it
/// is told how it ended.
const ENDED_TICKET_DAYS: i64 = 30;

/// What makes a ticket one that still lets someone in, at time `?now`.
const OPEN: &str =
    "(expires_at IS NULL OR expires_at > ?now) AND (uses_left IS NULL OR uses_left > 0)";

fn open_at(sql: &str, now_parameter: &str) -> String {
    sql.replace("{open}", &OPEN.replace("?now", now_parameter))
}

impl Db {
    /// Whether account `user_id` ever opened channel `room`, as far back
    /// as members are kept.
    pub async fn is_member(&self, room: &str, user_id: i64) -> anyhow::Result<bool> {
        let found = sqlx::query("SELECT 1 FROM channel_members WHERE room = ? AND user_id = ?")
            .bind(room)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(found.is_some())
    }

    /// Keeps a join ticket for `room` by its `hash`, made by the account
    /// at address `by`. Gives its number, or none if the room has as
    /// many open tickets as it may, or has one with this hash.
    pub async fn create_ticket(
        &self,
        room: &str,
        hash: &[u8],
        by: &str,
        label: Option<&str>,
        expires_at: Option<i64>,
        uses: Option<u32>,
    ) -> anyhow::Result<Option<u64>> {
        let now = crate::history::now();
        let mut tx = self.pool.begin().await?;
        let (open, same): (i64, i64) = sqlx::query_as(&open_at(
            "SELECT COALESCE(SUM({open}), 0), COALESCE(SUM(hash = ?3), 0)
               FROM join_tickets WHERE room = ?1",
            "?2",
        ))
        .bind(room)
        .bind(now)
        .bind(hash)
        .fetch_one(&mut *tx)
        .await?;
        if open >= i64::from(MOST_JOIN_TICKETS) || same > 0 {
            return Ok(None);
        }
        let id = sqlx::query(
            "INSERT INTO join_tickets (room, hash, maker, label, created_at, expires_at, uses_left)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(room)
        .bind(hash)
        .bind(by)
        .bind(label)
        .bind(now)
        .bind(expires_at)
        .bind(uses)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        tx.commit().await?;
        Ok(u64::try_from(id).ok())
    }

    /// The tickets of `room` that still let someone in, oldest first:
    /// those the account at address `by` made, or all of them.
    pub async fn tickets(&self, room: &str, by: Option<&str>) -> anyhow::Result<Vec<TicketInfo>> {
        let rows = sqlx::query(&open_at(
            "SELECT id, maker, label, created_at, expires_at, uses_left, used FROM join_tickets
              WHERE room = ?1 AND {open} AND (?3 IS NULL OR maker = ?3) ORDER BY id",
            "?2",
        ))
        .bind(room)
        .bind(crate::history::now())
        .bind(by)
        .fetch_all(&self.pool)
        .await?;
        let number = |n: i64| u64::try_from(n).unwrap_or(0);
        Ok(rows
            .into_iter()
            .map(|row| TicketInfo {
                id: number(row.get("id")),
                by: row.get("maker"),
                label: row.get("label"),
                created_at: number(row.get("created_at")),
                expires_at: row.get::<Option<i64>, _>("expires_at").map(number),
                uses_left: row
                    .get::<Option<i64>, _>("uses_left")
                    .map(|n| u32::try_from(n).unwrap_or(0)),
                used: u32::try_from(row.get::<i64, _>("used")).unwrap_or(u32::MAX),
            })
            .collect())
    }

    /// Revokes ticket `id` of `room` if it still lets someone in: only
    /// if the account at address `by` made it, when one is given.
    pub async fn revoke_ticket(
        &self,
        room: &str,
        id: u64,
        by: Option<&str>,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(&open_at(
            "DELETE FROM join_tickets
              WHERE room = ?1 AND id = ?4 AND {open} AND (?3 IS NULL OR maker = ?3)",
            "?2",
        ))
        .bind(room)
        .bind(crate::history::now())
        .bind(by)
        .bind(i64::try_from(id).unwrap_or(-1))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Revokes every ticket of `room`, and says how many still let
    /// someone in.
    pub async fn revoke_tickets(&self, room: &str) -> anyhow::Result<u32> {
        let mut tx = self.pool.begin().await?;
        let (open,): (i64,) = sqlx::query_as(&open_at(
            "SELECT COALESCE(SUM({open}), 0) FROM join_tickets WHERE room = ?1",
            "?2",
        ))
        .bind(room)
        .bind(crate::history::now())
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM join_tickets WHERE room = ?")
            .bind(room)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(u32::try_from(open).unwrap_or(u32::MAX))
    }

    /// Takes one use of `ticket` for `room`, or says why it lets nobody
    /// in. The ticket is compared by its hash with every one the room
    /// has, each in constant time, and the use is taken in one
    /// statement: of two that come for the last use, one gets it.
    pub async fn use_ticket(
        &self,
        room: &str,
        ticket: &JoinTicket,
    ) -> anyhow::Result<Result<(), TicketRefusal>> {
        let hash = ticket.hash();
        let rows = sqlx::query("SELECT id, hash FROM join_tickets WHERE room = ?")
            .bind(room)
            .fetch_all(&self.pool)
            .await?;
        let mut found = None;
        for row in rows {
            let kept: Vec<u8> = row.get("hash");
            if bool::from(kept.as_slice().ct_eq(&hash)) {
                found = Some(row.get::<i64, _>("id"));
            }
        }
        let Some(id) = found else {
            return Ok(Err(TicketRefusal::Unknown));
        };
        let now = crate::history::now();
        let done = sqlx::query(&open_at(
            "UPDATE join_tickets
                SET uses_left = uses_left - 1, used = used + 1, last_used_at = ?2
              WHERE id = ?1 AND {open}",
            "?2",
        ))
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() > 0 {
            return Ok(Ok(()));
        }
        let row = sqlx::query("SELECT expires_at FROM join_tickets WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(Err(match row {
            // Revoked since it was found.
            None => TicketRefusal::Unknown,
            Some(row) => match row.get::<Option<i64>, _>("expires_at") {
                Some(at) if at <= now => TicketRefusal::Expired,
                _ => TicketRefusal::UsedUp,
            },
        }))
    }

    /// Forgets the tickets that ended [`ENDED_TICKET_DAYS`] days ago or
    /// longer, and those of rooms that are no channel any more.
    pub(crate) async fn sweep_tickets(&self) -> anyhow::Result<()> {
        let before = crate::history::now() - ENDED_TICKET_DAYS * 86_400;
        sqlx::query(
            "DELETE FROM join_tickets
              WHERE (expires_at IS NOT NULL AND expires_at < ?1)
                 OR (uses_left = 0 AND COALESCE(last_used_at, created_at) < ?1)
                 OR room NOT IN (SELECT room_id FROM channels WHERE room_id IS NOT NULL)",
        )
        .bind(before)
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
    async fn a_ticket_lets_in_as_many_as_it_says_until_it_ends() {
        let db = db().await;
        let ticket = JoinTicket::random();
        let id = db
            .create_ticket(
                "r",
                &ticket.hash(),
                "kim@example.org",
                Some("Choir"),
                None,
                Some(2),
            )
            .await
            .unwrap()
            .unwrap();
        // The same hash twice is refused.
        assert_eq!(
            db.create_ticket("r", &ticket.hash(), "kim@example.org", None, None, None)
                .await
                .unwrap(),
            None
        );
        let listed = db.tickets("r", None).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);
        assert_eq!(listed[0].by, "kim@example.org");
        assert_eq!(listed[0].label.as_deref(), Some("Choir"));
        assert_eq!((listed[0].uses_left, listed[0].used), (Some(2), 0));
        // Another room's ticket, and one nobody made, are not known.
        assert_eq!(
            db.use_ticket("other", &ticket).await.unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(
            db.use_ticket("r", &JoinTicket::random()).await.unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(db.use_ticket("r", &ticket).await.unwrap(), Ok(()));
        assert_eq!(db.tickets("r", None).await.unwrap()[0].uses_left, Some(1));
        assert_eq!(db.use_ticket("r", &ticket).await.unwrap(), Ok(()));
        assert_eq!(
            db.use_ticket("r", &ticket).await.unwrap(),
            Err(TicketRefusal::UsedUp)
        );
        // Used up, it is not listed, and leaves room for another.
        assert!(db.tickets("r", None).await.unwrap().is_empty());

        // One that ended in time says so, whatever uses it has left.
        let late = JoinTicket::random();
        let past = crate::history::now() - 1;
        db.create_ticket("r", &late.hash(), "kim@example.org", None, Some(past), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            db.use_ticket("r", &late).await.unwrap(),
            Err(TicketRefusal::Expired)
        );
        assert!(db.tickets("r", None).await.unwrap().is_empty());
        // One with no end and no number lets in any number.
        let open = JoinTicket::random();
        db.create_ticket("r", &open.hash(), "sam@example.org", None, None, None)
            .await
            .unwrap()
            .unwrap();
        for _ in 0..5 {
            assert_eq!(db.use_ticket("r", &open).await.unwrap(), Ok(()));
        }
        let listed = db.tickets("r", None).await.unwrap();
        assert_eq!((listed[0].uses_left, listed[0].used), (None, 5));
    }

    #[tokio::test]
    async fn two_that_come_for_the_last_use_do_not_both_get_it() {
        let db = db().await;
        for _ in 0..20 {
            let ticket = JoinTicket::random();
            db.create_ticket("r", &ticket.hash(), "kim@example.org", None, None, Some(1))
                .await
                .unwrap()
                .unwrap();
            let (a, b) = tokio::join!(db.use_ticket("r", &ticket), db.use_ticket("r", &ticket));
            let (a, b) = (a.unwrap(), b.unwrap());
            assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
            assert!(
                [a, b].contains(&Err(TicketRefusal::UsedUp)),
                "the other is told it is used up"
            );
        }
    }

    #[tokio::test]
    async fn tickets_are_revoked_one_by_one_or_all_at_once() {
        let db = db().await;
        let (one, two, three) = (
            JoinTicket::random(),
            JoinTicket::random(),
            JoinTicket::random(),
        );
        let mut ids = Vec::new();
        for (ticket, by) in [
            (&one, "kim@example.org"),
            (&two, "sam@example.org"),
            (&three, "sam@example.org"),
        ] {
            ids.push(
                db.create_ticket("r", &ticket.hash(), by, None, None, None)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        // Each sees their own; an admin's list has them all.
        assert_eq!(
            db.tickets("r", Some("sam@example.org"))
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(db.tickets("r", None).await.unwrap().len(), 3);
        // Sam cannot revoke Kim's, nor anyone one of another room.
        assert!(
            !db.revoke_ticket("r", ids[0], Some("sam@example.org"))
                .await
                .unwrap()
        );
        assert!(!db.revoke_ticket("other", ids[0], None).await.unwrap());
        assert!(
            db.revoke_ticket("r", ids[1], Some("sam@example.org"))
                .await
                .unwrap()
        );
        assert!(!db.revoke_ticket("r", ids[1], None).await.unwrap());
        assert_eq!(
            db.use_ticket("r", &two).await.unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(db.use_ticket("r", &one).await.unwrap(), Ok(()));
        assert_eq!(db.revoke_tickets("r").await.unwrap(), 2);
        for ticket in [&one, &three] {
            assert_eq!(
                db.use_ticket("r", ticket).await.unwrap(),
                Err(TicketRefusal::Unknown)
            );
        }
        assert_eq!(db.revoke_tickets("r").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_channel_has_only_so_many_open_tickets() {
        let db = db().await;
        for _ in 0..MOST_JOIN_TICKETS {
            let ticket = JoinTicket::random();
            db.create_ticket("r", &ticket.hash(), "kim@example.org", None, None, None)
                .await
                .unwrap()
                .unwrap();
        }
        let more = JoinTicket::random();
        assert_eq!(
            db.create_ticket("r", &more.hash(), "kim@example.org", None, None, None)
                .await
                .unwrap(),
            None
        );
        // Another channel has its own.
        assert!(
            db.create_ticket("other", &more.hash(), "kim@example.org", None, None, None)
                .await
                .unwrap()
                .is_some()
        );
    }
}
