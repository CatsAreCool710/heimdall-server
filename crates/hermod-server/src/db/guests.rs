//! Guest passes: members of an invite-only channel whose membership
//! ends. And the members who joined with a listen-only ticket.

use hermod_proto::due::SignedChannelAction;
use hermod_proto::{GuestInfo, JoinAccept, TicketRecord, address_key};
use sqlx::Row;

use super::Db;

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
    /// Makes member `user_id` of `room` a guest until `until`, for
    /// tests: a join with a ticket writes the end of a guest pass with
    /// the membership ([`Db::join_with_ticket`]).
    #[cfg(test)]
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
        ticket: &TicketRecord,
        guest_until: Option<i64>,
        listener: bool,
    ) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        anyhow::ensure!(
            !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM channels WHERE room_id=? AND name IS NOT NULL)"
            )
            .bind(room)
            .fetch_one(&mut *tx)
            .await?,
            "A public channel takes no private ticket"
        );
        let origin = if accept.is_guest() {
            Box::pin(super::groups::expiry::origin(&mut tx, room, ticket))
                .await?
                .as_ref()
                .map(serde_json::to_vec)
                .transpose()?
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO channel_members
                 (room, user_id, last_open, join_accept, join_ticket, guest_until, listener,guest_origin)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7,?8)
             ON CONFLICT (room, user_id) DO UPDATE
                SET last_open = ?3, join_accept = ?4, join_ticket = ?5,
                    guest_until = COALESCE(?6, guest_until),
                    guest_origin = ?8, kept_by = NULL,
                    listener = MAX(listener, ?7)",
        )
        .bind(room)
        .bind(user_id)
        .bind(crate::history::now())
        .bind(serde_json::to_string(accept)?)
        .bind(serde_json::to_string(ticket)?)
        .bind(guest_until)
        .bind(listener)
        .bind(origin)
        .execute(&mut *tx)
        .await?;
        super::places::revoke(&mut tx, user_id, Some(room)).await?;
        Box::pin(super::places::recover(&mut tx, room, Some(user_id))).await?;
        // Capture the actual opening, never a later directory refresh,
        // reconstructed admission, or timestamp supplied by a client.
        sqlx::query(
            "INSERT INTO invitation_windows(channel,address,room,anchor,epoch,accepted)
            SELECT p.channel,p.address,g.room,g.epoch,g.epoch,? FROM account_places p
            JOIN channels c ON c.id=p.channel JOIN room_generations g ON g.room=c.room_id
            JOIN group_replay r ON r.room=g.room AND r.epoch=g.epoch
            WHERE c.name IS NULL AND g.room=? AND g.phase='active' AND p.address=?
            AND r.accepted>? ON CONFLICT(channel,address) DO NOTHING",
        )
        .bind(crate::history::now())
        .bind(room)
        .bind(&accept.address)
        .bind(super::groups::replay::cutoff(crate::history::now()))
        .execute(&mut *tx)
        .await?;
        super::groups::expiry::replaced(
            &mut tx,
            room,
            &hermod_proto::account_key(&accept.address),
            &self.permits,
        )
        .await?;
        tx.commit().await?;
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
            "SELECT join_accept, join_ticket FROM channel_members m WHERE m.room = ? AND user_id = ?
            AND NOT EXISTS(SELECT 1 FROM channels c WHERE c.room_id=m.room AND c.name IS NOT NULL)",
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
            .filter_map(|g| {
                Some(GuestInfo {
                    address: g.address,
                    until: u64::try_from(g.until).unwrap_or(0),
                    accept: g.accept?,
                })
            })
            .collect())
    }

    /// Settle only the pass seen by the sweep. Save the signed sources
    /// and invalidate sending before releasing a guest's place.
    pub(crate) async fn end_guest(&self, guest: &Guest, now: i64) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        if !super::groups::expiry::end(&mut tx, guest, now, &self.permits).await? {
            tx.commit().await?;
            return Ok(false);
        }
        let room = &guest.room;
        let user_id = guest.user_id;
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
            super::places::revoke(&mut tx, user_id, Some(room)).await?;
        }
        tx.commit().await?;
        Ok(ended)
    }

    /// Keep the pass observed by the caller, with the signed action
    /// or the verified promotion to staff that releases it.
    pub(crate) async fn keep_guest(
        &self,
        guest: &Guest,
        action: Option<&SignedChannelAction>,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let done = sqlx::query(
            "UPDATE channel_members SET guest_until=NULL,kept_by=?,guest_origin=NULL
              WHERE room=? AND user_id=? AND guest_until=? AND join_accept IS ?",
        )
        .bind(action.map(serde_json::to_string).transpose()?)
        .bind(&guest.room)
        .bind(guest.user_id)
        .bind(guest.until)
        .bind(
            guest
                .accept
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
        )
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0
            || !super::groups::expiry::keep(&mut tx, guest, action, &self.permits).await?
        {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Keeps `action`, what one of the staff signed to make member
    /// `user_id` of `room` a member whose time does not end or no
    /// Listener, with the membership.
    pub async fn keep_action(
        &self,
        room: &str,
        user_id: i64,
        action: &SignedChannelAction,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE channel_members SET kept_by = ? WHERE room = ? AND user_id = ?")
            .bind(serde_json::to_string(action)?)
            .bind(room)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// What one of the staff last signed to keep member `user_id` of
    /// `room` ([`Db::keep_action`]).
    pub async fn kept_action(
        &self,
        room: &str,
        user_id: i64,
    ) -> anyhow::Result<Option<SignedChannelAction>> {
        let kept: Option<Option<String>> = sqlx::query_scalar(
            "SELECT kept_by FROM channel_members WHERE room = ? AND user_id = ?",
        )
        .bind(room)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(kept.flatten().and_then(|k| serde_json::from_str(&k).ok()))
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_e2ee::AccountSecret;

    async fn db() -> Db {
        Db::open_in_memory().await.unwrap()
    }

    /// The ticket with hash `hash`, as some member signed it.
    fn record(hash: u8, listener: bool) -> TicketRecord {
        TicketRecord {
            hash: vec![hash; 32],
            key: vec![7; 32],
            label: None,
            expires_in: None,
            uses: None,
            guest: None,
            listener,
            by: "kim@example.org".into(),
            made: 900,
            signature: vec![8; 64],
        }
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
        db.join_with_ticket("r", sam, &accept, &record(1, true), Some(4_600), true)
            .await
            .unwrap();
        assert!(db.is_member("r", sam).await.unwrap());
        assert_eq!(
            db.join_of("r", sam).await.unwrap(),
            Some((accept, Some(record(1, true))))
        );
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
        db.join_with_ticket("r", sam, &plain, &record(3, false), None, false)
            .await
            .unwrap();
        assert_eq!(
            db.join_of("r", sam).await.unwrap(),
            Some((plain.clone(), Some(record(3, false))))
        );
        assert_eq!(
            db.guests(Some("r"), None, "example.org").await.unwrap()[0].until,
            4_600
        );
        assert_eq!(
            db.ticket_listeners("r", "example.org").await.unwrap().len(),
            1
        );
        // Even a stale row cannot send a private ticket back in Opened
        // for a public room.
        sqlx::query("INSERT INTO channels(name,room_id) VALUES('Garden','r')")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(db.join_of("r", sam).await.unwrap().is_none());
        assert!(
            db.join_with_ticket("r", sam, &plain, &record(3, false), None, false)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_guest_ends_on_time() {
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
        // Members are told of a guest with what its device signed:
        // without it, of none. (A guest pass is taken only with it.)
        assert!(db.guest_infos("r", "example.org").await.unwrap().is_empty());
        // Not over before its time, and a member who is no guest never.
        assert!(
            db.guests(None, Some(999_999), "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        let guest = &guests[0];
        assert!(!db.end_guest(guest, 999_999).await.unwrap());
        let other = Guest {
            user_id: kim,
            address: "kim@example.org".into(),
            ..guest.clone()
        };
        assert!(!db.end_guest(&other, 5_000_000).await.unwrap());
        assert_eq!(
            db.guests(None, Some(1_000_000), "example.org")
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(db.end_guest(guest, 1_000_000).await.unwrap());
        assert!(!db.is_member("r", sam).await.unwrap());
        assert!(db.is_member("r", kim).await.unwrap());
        assert!(!db.end_guest(guest, 1_000_000).await.unwrap());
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
        let absent = Guest {
            room: "r".into(),
            user_id: sam,
            address: "sam@example.org".into(),
            until: 1_000_000,
            accept: None,
        };
        assert!(!db.keep_guest(&absent, None).await.unwrap());
        db.set_guest("r", sam, 1_000_000).await.unwrap();
        let guest = db
            .guests(None, None, "example.org")
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert!(db.keep_guest(&guest, None).await.unwrap());
        assert!(
            db.guests(None, None, "example.org")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!db.end_guest(&guest, 5_000_000).await.unwrap());
        assert!(db.is_member("r", sam).await.unwrap());
        // What the staff signed for it is kept with the membership.
        assert_eq!(db.kept_action("r", sam).await.unwrap(), None);
        let action = AccountSecret::generate().sign_channel_action(
            "r",
            (b"group", 3),
            "sam@example.org",
            hermod_proto::due::ActionKind::KeepGuest,
            1_000,
        );
        db.keep_action("r", sam, &action).await.unwrap();
        assert_eq!(db.kept_action("r", sam).await.unwrap(), Some(action));
        // Opening the channel again leaves a guest a guest.
        db.set_guest("r", sam, 2_000_000).await.unwrap();
        db.note_member("r", sam).await.unwrap();
        assert_eq!(db.guests(None, None, "example.org").await.unwrap().len(), 1);
    }
}
