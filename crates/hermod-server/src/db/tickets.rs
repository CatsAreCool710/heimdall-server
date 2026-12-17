//! Join tickets: what lets a new member into an invite-only channel,
//! with its key. The table has a ticket's hash and never the ticket.
//!
//! Tickets of other kinds are kept the same way, in the same table:
//! what a ticket is for is its `room`, which for a channel's join
//! ticket is the room's id, for an account's contact ticket is
//! [`contact_scope`], and for a pairing ticket is [`PAIR_SCOPE`].

use hermod_proto::{JoinTicket, MOST_JOIN_TICKETS, TicketInfo, TicketRecord, TicketRefusal};
use sqlx::Row;
use subtle::ConstantTimeEq;

use super::Db;

/// Days a ticket that ended is kept, so that someone who comes with it
/// is told how it ended.
const ENDED_TICKET_DAYS: i64 = 30;

/// The most ended tickets kept for one room, account or server: the
/// oldest go first. Twice the open ones a room may have, so that the
/// links of a busy channel that ended lately still say how they ended,
/// and nobody fills the table by making links that end at once.
const MOST_ENDED_TICKETS: u32 = 2 * MOST_JOIN_TICKETS;

/// What makes a ticket one that still lets someone in, at time `?now`.
const OPEN: &str =
    "(expires_at IS NULL OR expires_at > ?now) AND (uses_left IS NULL OR uses_left > 0)";

fn open_at(sql: &str, now_parameter: &str) -> String {
    sql.replace("{open}", &OPEN.replace("?now", now_parameter))
}

/// What the contact tickets of account `user_id` are kept under. A
/// room's id is base64url, so it never reads like this.
pub fn contact_scope(user_id: i64) -> String {
    format!("contact:{user_id}")
}

/// What the server's pairing tickets are kept under
/// ([`hermod_proto::federation::PairingTicket`]). A room's id is 22
/// characters, so it never reads like this.
pub const PAIR_SCOPE: &str = "pair";

// One limit is kept for every kind.
const _: () = assert!(hermod_proto::MOST_CONTACT_TICKETS == MOST_JOIN_TICKETS);

/// A new ticket's terms as they are kept, if they are ones a ticket can
/// have ([`hermod_proto::TicketTerms::checked`]): its label, trimmed,
/// and when it ends.
pub fn ticket_terms(
    hash: &[u8],
    label: Option<String>,
    expires_in: Option<u32>,
    uses: Option<u32>,
) -> Option<(Option<String>, Option<i64>)> {
    let terms = hermod_proto::TicketTerms {
        label,
        expires_in,
        uses,
        ..Default::default()
    };
    let terms = terms.checked().ok().filter(|_| hash.len() == 32)?;
    Some((terms.label, ends_at(terms.expires_in)))
}

/// When a ticket that lasts `expires_in` seconds from now ends.
pub fn ends_at(expires_in: Option<u32>) -> Option<i64> {
    expires_in.map(|s| crate::history::now() + i64::from(s))
}

/// What a join ticket makes of whoever joins with it, beyond a member.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TicketPass {
    /// A guest, for this many seconds from joining.
    pub guest: Option<u32>,
    /// A Listener, who hears and reads and does not talk or write.
    pub listener: bool,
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
        self.create_pass(
            room,
            hash,
            by,
            label,
            expires_at,
            uses,
            TicketPass::default(),
            None,
        )
        .await
    }

    /// As [`Db::create_ticket`], for a ticket that makes whoever joins
    /// with it what `pass` says. `record` is the ticket as its maker's
    /// device signed it, for a channel's ticket.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_pass(
        &self,
        room: &str,
        hash: &[u8],
        by: &str,
        label: Option<&str>,
        expires_at: Option<i64>,
        uses: Option<u32>,
        pass: TicketPass,
        record: Option<&TicketRecord>,
    ) -> anyhow::Result<Option<u64>> {
        let record = record.map(serde_json::to_string).transpose()?;
        let now = crate::history::now();
        let mut tx = self.begin_write().await?;
        if Self::locked(&mut tx, room).await? {
            return Ok(None);
        }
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
            "INSERT INTO join_tickets
                    (room, hash, maker, label, created_at, expires_at, uses_left, guest,
                     listener, record)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(room)
        .bind(hash)
        .bind(by)
        .bind(label)
        .bind(now)
        .bind(expires_at)
        .bind(uses)
        .bind(pass.guest)
        .bind(pass.listener)
        .bind(record)
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
        // Of those that ended, only the newest are kept.
        let dropped = sqlx::query(&open_at(
            "DELETE FROM join_tickets
              WHERE room = ?1 AND NOT ({open})
                AND id NOT IN (SELECT id FROM join_tickets
                                WHERE room = ?1 AND NOT ({open})
                                ORDER BY id DESC LIMIT ?3)",
            "?2",
        ))
        .bind(room)
        .bind(now)
        .bind(MOST_ENDED_TICKETS)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if dropped > 0 {
            sqlx::query(
                "DELETE FROM ticket_uses WHERE ticket NOT IN (SELECT id FROM join_tickets)",
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(u64::try_from(id).ok())
    }

    /// The tickets of `room` that still let someone in, oldest first:
    /// those the account at address `by` made, or all of them.
    pub async fn tickets(&self, room: &str, by: Option<&str>) -> anyhow::Result<Vec<TicketInfo>> {
        let rows = sqlx::query(&open_at(
            "SELECT id, maker, label, created_at, expires_at, uses_left, used, guest, listener
               FROM join_tickets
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
                guest: row
                    .get::<Option<i64>, _>("guest")
                    .and_then(|s| u32::try_from(s).ok()),
                listener: row.get("listener"),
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

    /// Revokes the tickets of `room` that the account at address `by`
    /// made, as addresses are compared, and says how many still let
    /// someone in: a ticket ends with its maker's place in the channel.
    pub async fn revoke_tickets_of(&self, room: &str, by: &str) -> anyhow::Result<u32> {
        let mut tx = self.begin_write().await?;
        let count = Self::revoke_tickets_in(&mut tx, room, by).await?;
        tx.commit().await?;
        Ok(count)
    }

    pub(super) async fn revoke_tickets_in(
        tx: &mut sqlx::SqliteConnection,
        room: &str,
        by: &str,
    ) -> anyhow::Result<u32> {
        let now = crate::history::now();
        let rows = sqlx::query(&open_at(
            "SELECT id, maker, {open} AS open FROM join_tickets WHERE room = ?1",
            "?2",
        ))
        .bind(room)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        let mut open = 0u32;
        for row in rows {
            if !hermod_proto::same_address(&row.get::<String, _>("maker"), by) {
                continue;
            }
            open += u32::from(row.get::<bool, _>("open"));
            sqlx::query("DELETE FROM join_tickets WHERE id = ?")
                .bind(row.get::<i64, _>("id"))
                .execute(&mut *tx)
                .await?;
        }
        Ok(open)
    }

    /// The ticket of `room` whose hash is `hash`, as its maker signed
    /// it, if the room keeps one, open or ended. It takes no use.
    pub async fn ticket_record(
        &self,
        room: &str,
        hash: &[u8],
    ) -> anyhow::Result<Option<TicketRecord>> {
        let Some(id) = self.find_ticket(room, hash).await? else {
            return Ok(None);
        };
        let record: Option<String> =
            sqlx::query_scalar("SELECT record FROM join_tickets WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        Ok(record.and_then(|json| serde_json::from_str(&json).ok()))
    }

    /// Revokes every ticket of `room`, and says how many still let
    /// someone in.
    pub async fn revoke_tickets(&self, room: &str) -> anyhow::Result<u32> {
        let mut tx = self.begin_write().await?;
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

    /// Takes one use of the ticket of `room` whose hash is `hash`, for
    /// the account at address `who`, and says what it makes of whoever
    /// joins with it, or says why it lets nobody in. The caller has
    /// checked that the account holds the ticket
    /// ([`hermod_proto::TicketRecord::taken_with`]): the hash alone
    /// proves nothing. The use is taken in one statement: of two that
    /// come for the last use, one gets it.
    ///
    /// A ticket lets one account in once. An account that is no member
    /// any more, because it left, was kicked, or its guest pass ended,
    /// comes back only with a ticket it has not used: a kick from an
    /// invite-only channel would otherwise end nothing for whoever
    /// joined with a link that still has uses, and a guest pass would
    /// give the same guest its time again each time it ended.
    ///
    /// `agreed` is asked what the ticket makes of its holder before
    /// anything is kept: where it says no, the answer is
    /// [`TicketRefusal::Terms`] and no use is taken. A guest pass is
    /// taken only from an account whose device signed for it.
    pub async fn use_ticket(
        &self,
        room: &str,
        hash: &[u8],
        who: &str,
        agreed: &(dyn Fn(TicketPass) -> bool + Sync),
    ) -> anyhow::Result<Result<TicketPass, TicketRefusal>> {
        let Some(id) = self.find_ticket(room, hash).await? else {
            return Ok(Err(TicketRefusal::Unknown));
        };
        let mut tx = self.pool.begin().await?;
        if let Err(why) = Self::take_use(&mut tx, id).await? {
            return Ok(Err(why));
        }
        let row = sqlx::query("SELECT guest, listener FROM join_tickets WHERE id = ?")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        let pass = TicketPass {
            guest: row
                .get::<Option<i64>, _>("guest")
                .and_then(|s| u32::try_from(s).ok()),
            listener: row.get("listener"),
        };
        if !agreed(pass) {
            // Dropped with the use it took.
            return Ok(Err(TicketRefusal::Terms));
        }
        let first = sqlx::query("INSERT OR IGNORE INTO ticket_uses (ticket, who) VALUES (?, ?)")
            .bind(id)
            .bind(hermod_proto::account_key(who))
            .execute(&mut *tx)
            .await?
            .rows_affected()
            > 0;
        if !first {
            // Dropped with the use it took: the ticket keeps it for
            // someone else.
            return Ok(Err(TicketRefusal::UsedUp));
        }
        tx.commit().await?;
        Ok(Ok(pass))
    }

    /// Takes the one use of `ticket`, a pairing ticket of this server,
    /// and gives its number and who made it, or says why it pairs
    /// nothing. Compared and taken as [`Db::use_ticket`] does.
    pub async fn use_pair_ticket(
        &self,
        ticket: &JoinTicket,
    ) -> anyhow::Result<Result<(u64, String), TicketRefusal>> {
        let Some(id) = self.find_ticket(PAIR_SCOPE, &ticket.hash()).await? else {
            return Ok(Err(TicketRefusal::Unknown));
        };
        let mut tx = self.pool.begin().await?;
        let took = match Self::take_use(&mut tx, id).await? {
            Ok(()) => {
                let maker: String =
                    sqlx::query_scalar("SELECT maker FROM join_tickets WHERE id = ?")
                        .bind(id)
                        .fetch_one(&mut *tx)
                        .await?;
                Ok((u64::try_from(id).unwrap_or(0), maker))
            }
            Err(why) => Err(why),
        };
        tx.commit().await?;
        Ok(took)
    }

    /// Whether `ticket`, a contact ticket of account `user_id`, lets
    /// the account at address `from` send a contact request: one use
    /// is counted for each sender, however often it is asked about.
    ///
    /// Each sender is kept with the ticket, so a ticket with no number
    /// of uses lets through no more senders than the most uses a
    /// ticket can be given ([`hermod_proto::MOST_TICKET_USES`]):
    /// what is kept for one ticket has an end.
    pub async fn use_contact_ticket(
        &self,
        user_id: i64,
        ticket: &JoinTicket,
        from: &str,
    ) -> anyhow::Result<Result<(), TicketRefusal>> {
        let Some(id) = self
            .find_ticket(&contact_scope(user_id), &ticket.hash())
            .await?
        else {
            return Ok(Err(TicketRefusal::Unknown));
        };
        let from = hermod_proto::account_key(from);
        let mut tx = self.pool.begin().await?;
        // Noted first, in the same transaction as the use: of two
        // devices that ask at once about one sender, one counts it.
        let new = sqlx::query("INSERT OR IGNORE INTO ticket_uses (ticket, who) VALUES (?, ?)")
            .bind(id)
            .bind(&from)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            > 0;
        if !new {
            // A sender it let through before passes again, so that each
            // of the account's devices gets the same answer, but only
            // while the ticket lasts: a link that ended lets nobody
            // through, those from before included.
            let ended: bool = sqlx::query_scalar(
                "SELECT expires_at IS NOT NULL AND expires_at <= ? FROM join_tickets WHERE id = ?",
            )
            .bind(crate::history::now())
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .unwrap_or(true);
            return Ok(if ended {
                Err(TicketRefusal::Expired)
            } else {
                Ok(())
            });
        }
        let used: Option<i64> = sqlx::query_scalar("SELECT used FROM join_tickets WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        if used.is_some_and(|used| used >= i64::from(hermod_proto::MOST_TICKET_USES)) {
            // Not committed: nothing is kept of a sender it refuses.
            return Ok(Err(TicketRefusal::UsedUp));
        }
        let took = Self::take_use(&mut tx, id).await?;
        if took.is_ok() {
            tx.commit().await?;
        }
        Ok(took)
    }

    /// Whether `ticket` is one kept for `room`, open or ended. It takes
    /// no use.
    pub async fn is_ticket(&self, room: &str, ticket: &JoinTicket) -> anyhow::Result<bool> {
        Ok(self.find_ticket(room, &ticket.hash()).await?.is_some())
    }

    /// The number of the ticket kept for `room` whose hash is `hash`,
    /// if there is one: compared with every one the room has, each in
    /// constant time.
    async fn find_ticket(&self, room: &str, hash: &[u8]) -> anyhow::Result<Option<i64>> {
        let rows = sqlx::query("SELECT id, hash FROM join_tickets WHERE room = ?")
            .bind(room)
            .fetch_all(&self.pool)
            .await?;
        let mut found = None;
        for row in rows {
            let kept: Vec<u8> = row.get("hash");
            if bool::from(kept.as_slice().ct_eq(hash)) {
                found = Some(row.get::<i64, _>("id"));
            }
        }
        Ok(found)
    }

    /// Takes one use of ticket `id`, in one statement, or says why it
    /// has none to give.
    async fn take_use(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        id: i64,
    ) -> anyhow::Result<Result<(), TicketRefusal>> {
        let now = crate::history::now();
        let done = sqlx::query(&open_at(
            "UPDATE join_tickets
                SET uses_left = uses_left - 1, used = used + 1, last_used_at = ?2
              WHERE id = ?1 AND {open}",
            "?2",
        ))
        .bind(id)
        .bind(now)
        .execute(&mut **tx)
        .await?;
        if done.rows_affected() > 0 {
            return Ok(Ok(()));
        }
        let row = sqlx::query("SELECT expires_at FROM join_tickets WHERE id = ?")
            .bind(id)
            .fetch_optional(&mut **tx)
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
    /// longer, those of rooms that are no channel any more, and those
    /// of accounts that are gone.
    pub(crate) async fn sweep_tickets(&self) -> anyhow::Result<()> {
        let before = crate::history::now() - ENDED_TICKET_DAYS * 86_400;
        sqlx::query(
            "DELETE FROM join_tickets
              WHERE (expires_at IS NOT NULL AND expires_at < ?1)
                 OR (uses_left = 0 AND COALESCE(last_used_at, created_at) < ?1)
                 OR (room LIKE 'contact:%'
                     AND room NOT IN (SELECT 'contact:' || id FROM users))
                 OR (room NOT LIKE 'contact:%' AND room <> 'pair'
                     AND room NOT IN (SELECT room_id FROM channels WHERE room_id IS NOT NULL))",
        )
        .bind(before)
        .execute(&self.pool)
        .await?;
        sqlx::query("DELETE FROM ticket_uses WHERE ticket NOT IN (SELECT id FROM join_tickets)")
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

    /// Tickets made and revoked at once, over many connections. Each of
    /// these reads before it writes, which in a deferred transaction
    /// fails outright, waiting for nothing, when another connection
    /// wrote in between: the server answered "server error".
    #[tokio::test]
    async fn tickets_made_and_revoked_at_once_do_not_fail_when_busy() {
        use futures_util::future::join_all;
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open_with_backup(&dir.path().join("hermod.db"), 8, true)
            .await
            .unwrap();
        let make = |room: &'static str, i: usize| {
            let db = db.clone();
            async move {
                db.create_ticket(
                    room,
                    &JoinTicket::random().hash(),
                    &format!("m{}@example.org", i % 4),
                    None,
                    None,
                    None,
                )
                .await
            }
        };
        for made in join_all((0..64).map(|i| make("den", i))).await {
            assert!(made.unwrap().is_some());
        }
        // Each maker's tickets go, while others are made elsewhere.
        let revoked = join_all((0..4).map(|i| {
            let db = db.clone();
            async move {
                db.revoke_tickets_of("den", &format!("m{i}@example.org"))
                    .await
            }
        }));
        let (revoked, made) = tokio::join!(revoked, join_all((0..32).map(|i| make("lab", i))));
        assert_eq!(revoked.into_iter().map(Result::unwrap).sum::<u32>(), 64);
        for made in made {
            assert!(made.unwrap().is_some());
        }
        let (revoked, made) = tokio::join!(
            db.revoke_tickets("lab"),
            join_all((0..32).map(|i| make("den", i)))
        );
        assert_eq!(revoked.unwrap(), 32);
        for made in made {
            assert!(made.unwrap().is_some());
        }
    }

    /// A contact ticket with no number of uses remembers each sender
    /// it lets through, so it lets through as many as the most uses a
    /// ticket can be given, and no more.
    #[tokio::test]
    async fn a_contact_ticket_without_a_limit_remembers_no_more_senders_than_one_with() {
        let db = db().await;
        let ticket = JoinTicket::random();
        let id = db
            .create_ticket(
                &contact_scope(7),
                &ticket.hash(),
                "kim@example.org",
                None,
                None,
                None,
            )
            .await
            .unwrap()
            .unwrap();
        let id = i64::try_from(id).unwrap();
        assert_eq!(
            db.use_contact_ticket(7, &ticket, "sam@example.net")
                .await
                .unwrap(),
            Ok(())
        );
        sqlx::query("UPDATE join_tickets SET used = ? WHERE id = ?")
            .bind(hermod_proto::MOST_TICKET_USES)
            .bind(id)
            .execute(&db.pool)
            .await
            .unwrap();
        // Nobody new, and nothing kept of who asked.
        assert_eq!(
            db.use_contact_ticket(7, &ticket, "ana@example.net")
                .await
                .unwrap(),
            Err(TicketRefusal::UsedUp)
        );
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ticket_uses WHERE ticket = ?")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(kept, 1);
        // Those it let through still pass.
        assert_eq!(
            db.use_contact_ticket(7, &ticket, "sam@example.net")
                .await
                .unwrap(),
            Ok(())
        );
    }

    #[tokio::test]
    async fn a_contact_ticket_counts_one_use_for_each_sender() {
        let db = db().await;
        let ticket = JoinTicket::random();
        let scope = contact_scope(7);
        let id = db
            .create_ticket(
                &scope,
                &ticket.hash(),
                "kim@example.org",
                None,
                None,
                Some(2),
            )
            .await
            .unwrap()
            .unwrap();
        let used = |db: &Db| {
            let db = db.clone();
            let scope = scope.clone();
            async move { db.tickets(&scope, None).await.unwrap()[0].used }
        };
        // Asked about one sender three times, in whatever case their
        // address is written: one use.
        for from in ["sam@example.net", "Sam@Example.NET", "sam@example.net"] {
            assert_eq!(
                db.use_contact_ticket(7, &ticket, from).await.unwrap(),
                Ok(())
            );
        }
        assert_eq!(used(&db).await, 1);
        assert_eq!(
            db.use_contact_ticket(7, &ticket, "ana@example.net")
                .await
                .unwrap(),
            Ok(())
        );
        // Used up: nobody new, and those it let through still pass.
        assert_eq!(
            db.use_contact_ticket(7, &ticket, "bo@example.net")
                .await
                .unwrap(),
            Err(TicketRefusal::UsedUp)
        );
        assert_eq!(
            db.use_contact_ticket(7, &ticket, "sam@example.net")
                .await
                .unwrap(),
            Ok(())
        );
        // A refusal is not kept as a use: with a use to give, the same
        // sender would get it.
        let uses: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ticket_uses WHERE ticket = ?")
            .bind(i64::try_from(id).unwrap())
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(uses, 2);
        // Another account's ticket, a channel's ticket and one nobody
        // made are not known.
        assert_eq!(
            db.use_contact_ticket(8, &ticket, "sam@example.net")
                .await
                .unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(
            db.use_ticket("r", &ticket.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(
            db.use_contact_ticket(7, &JoinTicket::random(), "sam@example.net")
                .await
                .unwrap(),
            Err(TicketRefusal::Unknown)
        );
        // Revoked: it lets nobody through, those from before included.
        // It is used up, so it is not one that revoking by number
        // finds; revoking all takes it away.
        assert!(!db.revoke_ticket(&scope, id, None).await.unwrap());
        assert_eq!(db.revoke_tickets(&scope).await.unwrap(), 0);
        assert_eq!(
            db.use_contact_ticket(7, &ticket, "sam@example.net")
                .await
                .unwrap(),
            Err(TicketRefusal::Unknown)
        );

        // One that ends: the sender it let through passes while it
        // lasts, and not after.
        let short = JoinTicket::random();
        let short_id = db
            .create_ticket(
                &scope,
                &short.hash(),
                "kim@example.org",
                None,
                Some(crate::history::now() + 60),
                None,
            )
            .await
            .unwrap()
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                db.use_contact_ticket(7, &short, "sam@example.net")
                    .await
                    .unwrap(),
                Ok(())
            );
        }
        sqlx::query("UPDATE join_tickets SET expires_at = ? WHERE id = ?")
            .bind(crate::history::now() - 1)
            .bind(i64::try_from(short_id).unwrap())
            .execute(&db.pool)
            .await
            .unwrap();
        assert_eq!(
            db.use_contact_ticket(7, &short, "sam@example.net")
                .await
                .unwrap(),
            Err(TicketRefusal::Expired)
        );

        // One that ended.
        let ended = JoinTicket::random();
        db.create_ticket(
            &scope,
            &ended.hash(),
            "kim@example.org",
            None,
            Some(crate::history::now() - 1),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            db.use_contact_ticket(7, &ended, "sam@example.net")
                .await
                .unwrap(),
            Err(TicketRefusal::Expired)
        );
    }

    #[test]
    fn a_tickets_terms_are_held_to_their_limits() {
        let hash = [0u8; 32];
        assert_eq!(
            ticket_terms(&hash, Some("  Choir  ".into()), None, Some(1)),
            Some((Some("Choir".into()), None))
        );
        assert_eq!(
            ticket_terms(&hash, Some("  ".into()), None, None),
            Some((None, None))
        );
        let ends = ticket_terms(&hash, None, Some(60), None)
            .unwrap()
            .1
            .unwrap();
        assert!((ends - crate::history::now() - 60).abs() <= 1);
        assert_eq!(ticket_terms(&[0u8; 31], None, None, None), None);
        assert_eq!(ticket_terms(&hash, Some("a\nb".into()), None, None), None);
        assert_eq!(
            ticket_terms(
                &hash,
                Some("x".repeat(hermod_proto::MAX_TICKET_LABEL + 1)),
                None,
                None
            ),
            None
        );
        assert_eq!(ticket_terms(&hash, None, Some(0), None), None);
        assert_eq!(
            ticket_terms(
                &hash,
                None,
                Some(hermod_proto::MOST_TICKET_SECONDS + 1),
                None
            ),
            None
        );
        assert_eq!(ticket_terms(&hash, None, None, Some(0)), None);
        assert_eq!(
            ticket_terms(&hash, None, None, Some(hermod_proto::MOST_TICKET_USES + 1)),
            None
        );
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
            db.use_ticket("other", &ticket.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(
            db.use_ticket(
                "r",
                &JoinTicket::random().hash(),
                "sam@example.org",
                &|_| true
            )
            .await
            .unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(
            db.use_ticket("r", &ticket.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Ok(TicketPass::default())
        );
        assert_eq!(db.tickets("r", None).await.unwrap()[0].uses_left, Some(1));
        assert_eq!(
            db.use_ticket("r", &ticket.hash(), "ana@example.org", &|_| true)
                .await
                .unwrap(),
            Ok(TicketPass::default())
        );
        assert_eq!(
            db.use_ticket("r", &ticket.hash(), "bo@example.org", &|_| true)
                .await
                .unwrap(),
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
            db.use_ticket("r", &late.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Err(TicketRefusal::Expired)
        );
        assert!(db.tickets("r", None).await.unwrap().is_empty());
        // One with no end and no number lets in any number.
        let open = JoinTicket::random();
        db.create_ticket("r", &open.hash(), "sam@example.org", None, None, None)
            .await
            .unwrap()
            .unwrap();
        for n in 0..5 {
            assert_eq!(
                db.use_ticket(
                    "r",
                    &open.hash(),
                    &format!("member{n}@example.org"),
                    &|_| true
                )
                .await
                .unwrap(),
                Ok(TicketPass::default())
            );
        }
        let listed = db.tickets("r", None).await.unwrap();
        assert_eq!((listed[0].uses_left, listed[0].used), (None, 5));
    }

    #[tokio::test]
    async fn only_the_newest_ended_tickets_are_kept() {
        let db = db().await;
        let rows = |db: &Db, room: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM join_tickets WHERE room = ?")
                    .bind(room)
                    .fetch_one(&db.pool)
                    .await
                    .unwrap()
            }
        };
        // Another room's ended ticket, and an open one of this room.
        let before = crate::history::now() - 10;
        for (room, ends) in [("other", Some(before)), ("r", None)] {
            db.create_ticket(
                room,
                &JoinTicket::random().hash(),
                "kim@example.org",
                None,
                ends,
                None,
            )
            .await
            .unwrap()
            .unwrap();
        }
        // Tickets that ended as they were made, more than are kept: the
        // open ones never reach their limit, so each is taken.
        let mut first = None;
        for _ in 0..MOST_ENDED_TICKETS + 5 {
            let id = db
                .create_ticket(
                    "r",
                    &JoinTicket::random().hash(),
                    "kim@example.org",
                    None,
                    Some(before),
                    None,
                )
                .await
                .unwrap()
                .unwrap();
            first.get_or_insert(id);
        }
        assert_eq!(rows(&db, "r").await, i64::from(MOST_ENDED_TICKETS) + 1);
        assert_eq!(rows(&db, "other").await, 1);
        // The open one is among them, and the oldest ended one is not.
        assert_eq!(db.tickets("r", None).await.unwrap().len(), 1);
        let oldest: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM join_tickets WHERE id = ?")
            .bind(first.unwrap() as i64)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(oldest, 0);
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
            let hash = ticket.hash();
            let (a, b) = tokio::join!(
                db.use_ticket("r", &hash, "sam@example.org", &|_| true),
                db.use_ticket("r", &hash, "ana@example.org", &|_| true)
            );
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
            db.use_ticket("r", &two.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Err(TicketRefusal::Unknown)
        );
        assert_eq!(
            db.use_ticket("r", &one.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Ok(TicketPass::default())
        );
        assert_eq!(db.revoke_tickets("r").await.unwrap(), 2);
        for ticket in [&one, &three] {
            assert_eq!(
                db.use_ticket("r", &ticket.hash(), "sam@example.org", &|_| true)
                    .await
                    .unwrap(),
                Err(TicketRefusal::Unknown)
            );
        }
        assert_eq!(db.revoke_tickets("r").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_guest_pass_says_how_long_its_holder_stays() {
        let db = db().await;
        let pass = JoinTicket::random();
        let id = db
            .create_pass(
                "r",
                &pass.hash(),
                "kim@example.org",
                None,
                None,
                Some(2),
                TicketPass {
                    guest: Some(3600),
                    listener: true,
                },
                None,
            )
            .await
            .unwrap()
            .unwrap();
        let listed = db.tickets("r", None).await.unwrap();
        assert_eq!((listed[0].id, listed[0].guest), (id, Some(3600)));
        assert!(listed[0].listener);
        assert_eq!(
            db.use_ticket("r", &pass.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Ok(TicketPass {
                guest: Some(3600),
                listener: true,
            })
        );
        // A ticket that is no guest pass makes a member.
        let plain = JoinTicket::random();
        db.create_ticket("r", &plain.hash(), "kim@example.org", None, None, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            db.use_ticket("r", &plain.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Ok(TicketPass::default())
        );
        let plain = &db.tickets("r", None).await.unwrap()[1];
        assert_eq!((plain.guest, plain.listener), (None, false));
    }

    /// A guest's time counts from joining. A pass that still has uses
    /// must not give the same account that time again when it ends.
    #[tokio::test]
    async fn a_guest_pass_lets_one_account_in_once() {
        let db = db().await;
        let pass = JoinTicket::random();
        let guest = TicketPass {
            guest: Some(3600),
            listener: false,
        };
        db.create_pass(
            "r",
            &pass.hash(),
            "kim@example.org",
            None,
            None,
            Some(3),
            guest,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let left = |db: &Db| {
            let db = db.clone();
            async move { db.tickets("r", None).await.unwrap()[0].uses_left }
        };
        assert_eq!(
            db.use_ticket("r", &pass.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Ok(guest)
        );
        assert_eq!(left(&db).await, Some(2));
        // The same account again, however its address is written: no
        // second pass, and no use is taken from the others.
        for again in ["sam@example.org", " Sam@Example.ORG "] {
            assert_eq!(
                db.use_ticket("r", &pass.hash(), again, &|_| true)
                    .await
                    .unwrap(),
                Err(TicketRefusal::UsedUp)
            );
        }
        assert_eq!(left(&db).await, Some(2));
        // Someone else still gets in with it, and an account of the
        // same name on another server is someone else.
        for other in ["ana@example.org", "sam@example.net"] {
            assert_eq!(
                db.use_ticket("r", &pass.hash(), other, &|_| true)
                    .await
                    .unwrap(),
                Ok(guest)
            );
        }
        assert!(db.tickets("r", None).await.unwrap().is_empty());

        // A ticket that is no guest pass lets an account in once too:
        // someone who was kicked from the channel does not come back
        // with the link they first joined with. It has no number of
        // uses, and the second try takes nothing from it.
        let plain = JoinTicket::random();
        db.create_ticket("r", &plain.hash(), "kim@example.org", None, None, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            db.use_ticket("r", &plain.hash(), "sam@example.org", &|_| true)
                .await
                .unwrap(),
            Ok(TicketPass::default())
        );
        assert_eq!(
            db.use_ticket("r", &plain.hash(), "Sam@Example.Org", &|_| true)
                .await
                .unwrap(),
            Err(TicketRefusal::UsedUp)
        );
        assert_eq!(db.tickets("r", None).await.unwrap()[0].used, 1);
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ticket_uses")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(kept, 4);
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

    #[tokio::test]
    async fn a_pairing_ticket_pairs_once_and_outlives_the_sweep() {
        let db = db().await;
        let ticket = JoinTicket::random();
        let ends = crate::history::now() + 600;
        let id = db
            .create_ticket(
                PAIR_SCOPE,
                &ticket.hash(),
                "operator",
                None,
                Some(ends),
                Some(1),
            )
            .await
            .unwrap()
            .unwrap();
        // It is of no room and no account, and the sweep leaves it.
        db.sweep_tickets().await.unwrap();
        assert_eq!(db.tickets(PAIR_SCOPE, None).await.unwrap().len(), 1);
        // Another ticket is not it.
        let other = db.use_pair_ticket(&JoinTicket::random()).await.unwrap();
        assert_eq!(other, Err(TicketRefusal::Unknown));
        let used = db.use_pair_ticket(&ticket).await.unwrap();
        assert_eq!(used, Ok((id, "operator".to_string())));
        let again = db.use_pair_ticket(&ticket).await.unwrap();
        assert_eq!(again, Err(TicketRefusal::UsedUp));
        // Used up, it is kept for a while so that whoever comes with
        // it is told how it ended.
        db.sweep_tickets().await.unwrap();
        assert!(db.tickets(PAIR_SCOPE, None).await.unwrap().is_empty());
        let again = db.use_pair_ticket(&ticket).await.unwrap();
        assert_eq!(again, Err(TicketRefusal::UsedUp));
    }

    /// A member of an invite-only channel opens it again without a
    /// ticket for a year after they last did
    /// ([`hermod_proto::JOINED_MEMBER_DAYS`]): the daily sweep keeps
    /// their place that long. A member on another server keeps it as
    /// long, though their server has not connected them for 30 days and
    /// the hub forgets other accounts by then.
    #[tokio::test]
    async fn a_member_on_another_server_keeps_their_place_as_long_as_a_local_one() {
        let db = db().await;
        sqlx::query("INSERT INTO channels (name, room_id) VALUES (NULL, 'den')")
            .execute(&db.pool)
            .await
            .unwrap();
        // Kim is the hub's own; Ana is on another server. Both last
        // opened the channel 40 days ago.
        let ago = crate::history::now() - 40 * 86_400;
        let ana = hermod_proto::address_key("Ana", "example.net");
        let ana = -db.remote_member(&ana, ago, || true).await.unwrap().unwrap();
        for member in [7, ana] {
            db.note_member("den", member).await.unwrap();
            sqlx::query("UPDATE channel_members SET last_open = ? WHERE user_id = ?")
                .bind(ago)
                .bind(member)
                .execute(&db.pool)
                .await
                .unwrap();
        }
        // The daily sweep, and the hourly tidy of other servers' accounts.
        db.sweep().await.unwrap();
        db.tidy_followers(crate::history::now() - hermod_proto::federation::FOLLOWER_SECONDS)
            .await
            .unwrap();
        assert!(db.is_member("den", 7).await.unwrap());
        assert!(
            db.is_member("den", ana).await.unwrap(),
            "the member on another server lost their place after 40 days"
        );
        // A year on, both places go, and the account with its.
        let long_ago = crate::history::now() - 400 * 86_400;
        sqlx::query("UPDATE channel_members SET last_open = ?")
            .bind(long_ago)
            .execute(&db.pool)
            .await
            .unwrap();
        db.sweep().await.unwrap();
        db.tidy_followers(crate::history::now() - hermod_proto::federation::FOLLOWER_SECONDS)
            .await
            .unwrap();
        assert!(!db.is_member("den", 7).await.unwrap());
        assert!(!db.is_member("den", ana).await.unwrap());
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM remote_members")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(left, 0, "the account on another server was kept");
    }

    /// An old follower connection can expire without cancelling a
    /// remote member's place. Leaving gives up a place, never a channel.
    #[tokio::test]
    async fn a_member_on_another_server_counts_when_the_last_one_here_leaves() {
        let db = db().await;
        sqlx::query("INSERT INTO channels (name, room_id) VALUES (NULL, 'den')")
            .execute(&db.pool)
            .await
            .unwrap();
        let ago = crate::history::now() - 40 * 86_400;
        let ana = hermod_proto::address_key("Ana", "example.net");
        let ana = -db.remote_member(&ana, ago, || true).await.unwrap().unwrap();
        for member in [7, ana] {
            db.note_member("den", member).await.unwrap();
        }
        db.tidy_followers(crate::history::now() - hermod_proto::federation::FOLLOWER_SECONDS)
            .await
            .unwrap();
        assert!(db.forget_member("den", 7).await.unwrap());
        assert_eq!(db.member_status("den", ana).await.unwrap(), (1, true));
        assert!(db.forget_member("den", ana).await.unwrap());
        assert_eq!(db.member_status("den", ana).await.unwrap(), (0, false));
        assert!(db.channel_by_room("den").await.unwrap().is_some());
    }
}
