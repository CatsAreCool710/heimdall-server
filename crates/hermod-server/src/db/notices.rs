//! Durable, account-scoped projections. Record them in the write that
//! changes the channel. Only the recipient's own apps may read or
//! acknowledge them. Redelivery is by the same id until acknowledged.

use super::Db;
use crate::{AppState, history::now};
use hermod_proto::{
    IdentityInfo, JoinAccept, ServerMessage, TicketRecord,
    binding::Account,
    binding::{Channel, Id},
    control::settlement::{ChannelNotice, MemberNotice, MemberReason},
    moderation::{ChannelState, Level},
    same_address, split_address,
    wire::{AccountResult, Forwarded},
};
use sqlx::{Row, SqliteConnection};

// Keep a single in-flight notice per home so a later revision cannot
// pass a lost receipt. Other work, including terminal account events,
// can still use the link. Never fill a saturated peer's queue here.
const UNCLAIMED: &str = "SELECT n.* FROM member_notices n
    WHERE NOT n.local AND (n.expires IS NULL OR n.expires>unixepoch())
    AND NOT EXISTS(SELECT 1 FROM control_outbox o
        WHERE o.destination=n.home AND o.notice_sequence IS NOT NULL
        AND (o.expires IS NULL OR o.expires>unixepoch()))
    AND (SELECT count(*) FROM control_outbox o WHERE o.destination=n.home)<1000
    AND n.sequence=(SELECT min(m.sequence) FROM member_notices m
        WHERE NOT m.local AND m.home=n.home AND (m.expires IS NULL OR m.expires>unixepoch()))
    ORDER BY n.sequence LIMIT 32";

impl Db {
    pub(crate) async fn queue_notices(&self, config: &crate::Config) -> anyhow::Result<()> {
        if sqlx::query(UNCLAIMED)
            .fetch_optional(&self.pool)
            .await?
            .is_none()
        {
            return Ok(());
        }
        let at = now();
        let (id, signer) =
            crate::federation::keys::signing_key(self, &config.federation, at).await?;
        let issuer = super::standing::Issuer {
            domain: &config.domain,
            id: &id,
            signer: &signer,
            now: at,
        };
        let mut tx = self.begin_write().await?;
        for row in sqlx::query(UNCLAIMED).fetch_all(&mut *tx).await? {
            let home: &str = row.try_get("home")?;
            let account = Account {
                address: row.try_get("address")?,
                incarnation: Id(row.try_get::<&[u8], _>("lifetime")?.try_into()?),
                identity: row.try_get::<&[u8], _>("identity")?.try_into()?,
            };
            let notice: MemberNotice = serde_json::from_slice(row.try_get("body")?)?;
            anyhow::ensure!(
                notice.channel.host == config.domain
                    && account.at_home(home)
                    && home != config.domain,
                "Invalid notice route"
            );
            let expires: Option<i64> = row.try_get("expires")?;
            let change = Forwarded::Notice {
                account,
                notice: Box::new(notice),
                expires,
            };
            let seq = super::routes::enqueue(&mut tx, &issuer, home, &change).await?;
            sqlx::query("UPDATE control_outbox SET notice_sequence=?,expires=? WHERE sequence=?")
                .bind(row.try_get::<i64, _>("sequence")?)
                .bind(expires)
                .bind(seq)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

// A forwarded notice is a prompt to check a channel, never authority
// to erase a copy. A remote contact can end here only when its inviter
// at the host has closed or replaced their identity. The device still
// checks both signatures against its own invitation and expected pair.
pub(super) async fn receive(
    conn: &mut SqliteConnection,
    recipient: &Account,
    notice: &MemberNotice,
    expires: Option<i64>,
    issuer: &super::standing::Issuer<'_>,
    keys: &[hermod_proto::federation::ServerKey],
) -> anyhow::Result<Vec<(i64, ServerMessage)>> {
    use anyhow::{Context, ensure};
    use hermod_proto::{control::Standing, record::Digest};
    let peer = &notice.channel.host;
    let home = issuer.domain;
    let now = issuer.now;
    let lifetime = recipient.incarnation.0.as_slice();
    let identity = recipient.identity.as_slice();
    let mut scope = Digest::of(
        "incoming channel notices",
        &[
            peer.as_bytes(),
            &notice.channel.creation.0,
            &notice.channel.origin_hash,
        ],
    );
    if let ChannelNotice::ContactEnded { proof } = &notice.change {
        let (key, end) = keys
            .iter()
            .find_map(|k| proof.ending.open(&k.key).map(|e| (k, e)))
            .context("Unknown contact signer")?;
        ensure!(
            super::delivery::history(conn, peer, key.generation.try_into()?).await? == *key
                && key.origin(peer).issued(&end.issuer, now)
                && end.notice == notice.id
                && end.closure == proof.closure.digest(),
            "Invalid contact ending"
        );
        let (key, event) = keys
            .iter()
            .find_map(|k| proof.closure.open(&k.key).map(|e| (k, e)))
            .context("Unknown account signer")?;
        ensure!(
            super::delivery::history(conn, peer, key.generation.try_into()?).await? == *key
                && key.origin(peer).issued(&event.issuer, now)
                && event.account.at_home(peer)
                && event.sequence > 0
                && (event.standing == Standing::Closed || event.retirement().is_some()),
            "Invalid contact closure"
        );
        scope = Digest::of(
            "incoming contact ending",
            &[peer.as_bytes(), &end.invitation.0],
        );
    }
    // Stale accounts, unrelated routes and expired deliveries settle
    // indistinguishably. No notice follows reuse of an address.
    if expires.is_some_and(|until| until <= now)
        || super::authority::principal(conn, &recipient.address, home)
            .await?
            .as_ref()
            != Some(recipient)
        || !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM account_routes
            WHERE lifetime=? AND identity=? AND destination=?)",
        )
        .bind(lifetime)
        .bind(identity)
        .bind(peer)
        .fetch_one(&mut *conn)
        .await?
    {
        return Ok(Vec::new());
    }
    let creation = scope.0.as_slice();
    if matches!(notice.change, ChannelNotice::ChannelEnded { .. }) {
        sqlx::query(
            "UPDATE member_notices SET expires=? WHERE local
            AND creation=? AND lifetime=? AND identity=? AND source_host=? AND expires IS NULL",
        )
        .bind(expires)
        .bind(creation)
        .bind(lifetime)
        .bind(identity)
        .bind(peer)
        .execute(&mut *conn)
        .await?;
    }
    let done = sqlx::query("INSERT INTO member_notices(notice,creation,revision,lifetime,identity,address,home,local,body,expires,source_host)
        SELECT ?,?,?,?,?,?,?,1,?,?,? WHERE
        (SELECT count(*) FROM member_notices WHERE lifetime=? AND source_host IS NOT NULL)<1000")
        .bind(notice.id.0.as_slice()).bind(creation).bind(i64::try_from(notice.revision)?)
        .bind(lifetime).bind(identity).bind(&recipient.address).bind(home)
        .bind(serde_json::to_vec(notice)?).bind(expires).bind(peer).bind(lifetime)
        .execute(&mut *conn).await?;
    ensure!(done.rows_affected() == 1, "Full member notice queue");
    ready(conn, done.last_insert_rowid() - 1).await
}

// An old signed head can end before there are any public leaves or
// materialized places. Recover recipients from the signed assignments
// and ticket evidence without granting a place or consulting last_open.
async fn terminal_audience(
    conn: &mut SqliteConnection,
    room: &str,
    host: &str,
    state: &ChannelState,
    users: &mut Vec<Account>,
) -> anyhow::Result<()> {
    let Some(roster) = state
        .admins(None)
        .map(|a| a.roster)
        .or_else(|| state.ownerless_end())
    else {
        return Ok(());
    };
    for a in &roster.admins {
        if a.level == Level::Owner
            && let Some(owner) = super::authority::principal(conn, &a.address, host).await?
            && owner.identity.as_slice() == a.key
        {
            users.push(owner);
        }
    }
    let members = sqlx::query("SELECT m.join_accept,m.join_ticket,a.incarnation,u.identity,u.name_key
        FROM channel_members m JOIN users u ON u.id=m.user_id
        JOIN account_lifetimes a ON a.account=u.id
        WHERE m.room=? AND (m.guest_until IS NULL OR m.guest_until>?)
        AND m.join_accept IS NOT NULL AND m.join_ticket IS NOT NULL AND u.identity IS NOT NULL AND NOT u.pending")
        .bind(room).bind(now()).fetch_all(&mut *conn).await?;
    for row in members {
        let (Ok(accept), Ok(ticket), Ok(identity)) = (
            serde_json::from_str::<JoinAccept>(row.try_get("join_accept")?),
            serde_json::from_str::<TicketRecord>(row.try_get("join_ticket")?),
            serde_json::from_str::<IdentityInfo>(row.try_get("identity")?),
        ) else {
            continue;
        };
        let address = format!("{}@{host}", row.try_get::<&str, _>("name_key")?);
        if same_address(&address, &accept.address)
            && accept.holds(room, &identity.identity_key)
            && (!accept.is_guest() || accept.until() > now() as u64)
            && ticket.taken_with(room, &accept)
            && roster
                .admins
                .iter()
                .any(|a| same_address(&ticket.by, &a.address) && ticket.holds(room, &a.key))
        {
            users.push(Account {
                address,
                identity: identity.identity_key.as_slice().try_into()?,
                incarnation: Id(row.try_get::<&[u8], _>("incarnation")?.try_into()?),
            });
        }
    }
    Ok(())
}

/// None denotes terminal disposal. Capture the audience before cascading
/// the channel's authority and places. Multiple devices mean one account
/// notification, including for a member who is also an Owner.
pub(super) async fn record(
    conn: &mut SqliteConnection,
    room: &str,
    change: Option<MemberReason>,
) -> anyhow::Result<()> {
    let Some(head)=sqlx::query("SELECT c.id,c.local,c.state,h.creation,h.origin,h.host,x.revision,
        (x.locked OR EXISTS(SELECT 1 FROM admission_reviews v WHERE v.channel=c.id)) AS locked,
        (NOT x.delisted AND (c.name IS NOT NULL OR EXISTS(SELECT 1 FROM channel_listings l WHERE l.room=c.room_id))) AS listed,
        c.suspended_at!=0 AS suspended,
        (SELECT CASE WHEN COUNT(*)=COUNT(until_at) THEN MAX(until_at) END FROM channel_holds WHERE channel=c.id) AS until_at,
        COALESCE(g.generation,0) AS generation
        FROM channels c JOIN authority_heads h ON h.channel=c.id JOIN channel_controls x ON x.channel=c.id
        LEFT JOIN room_generations g ON g.room=c.room_id
        WHERE c.room_id=? AND (h.status='verified' OR (? AND h.host IS NOT NULL AND h.origin IS NOT NULL))")
        .bind(room).bind(change.is_none()).fetch_optional(&mut *conn).await? else {return Ok(())};
    let channel = Channel {
        host: head.try_get("host")?,
        creation: Id(head.try_get::<&[u8], _>("creation")?.try_into()?),
        origin_hash: head.try_get::<&[u8], _>("origin")?.try_into()?,
    };
    let revision = head
        .try_get::<i64, _>("revision")?
        .checked_add(i64::from(change.is_none()))
        .ok_or_else(|| anyhow::anyhow!("Control revision exhausted"))?;
    let expiry = change.is_none().then(|| now() + 30 * 86400);
    let change = if let Some(reason) = change {
        ChannelNotice::ChannelChanged {
            joins_locked: head.try_get("locked")?,
            listed: head.try_get("listed")?,
            suspended: head.try_get("suspended")?,
            until: head.try_get("until_at")?,
            reason,
        }
    } else {
        // A terminal delivery deadline also bounds superseded pending
        // notices for this channel, even when their recipients left.
        sqlx::query("UPDATE member_notices SET expires=? WHERE creation=? AND expires IS NULL")
            .bind(expiry)
            .bind(channel.creation.0.as_slice())
            .execute(&mut *conn)
            .await?;
        ChannelNotice::ChannelEnded {
            generation: head.try_get::<i64, _>("generation")?.try_into()?,
        }
    };
    let rows=sqlx::query("SELECT address,incarnation AS lifetime,identity FROM channel_owners WHERE channel=?1 AND active
        UNION SELECT address,lifetime,identity FROM account_places WHERE channel=?1 AND (guest_until IS NULL OR guest_until>?2)")
        .bind(head.try_get::<i64,_>("id")?).bind(now()).fetch_all(&mut *conn).await?;
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        users.push(Account {
            address: row.try_get("address")?,
            incarnation: Id(row.try_get::<&[u8], _>("lifetime")?.try_into()?),
            identity: row.try_get::<&[u8], _>("identity")?.try_into()?,
        });
    }
    if expiry.is_some()
        && let Some(json) = head.try_get::<Option<&str>, _>("state")?
        && let Ok(state) = serde_json::from_str::<ChannelState>(json)
    {
        let state = super::succession::restore(conn, room, state).await?;
        terminal_audience(conn, room, &channel.host, &state, &mut users).await?;
    }
    for user in users {
        let address = user.address.as_str();
        let Some(home) = split_address(address).1 else {
            continue;
        };
        let local = home == channel.host;
        if !local && head.try_get::<bool, _>("local")? {
            continue;
        }
        let notice = MemberNotice {
            id: Id::fresh(),
            channel: channel.clone(),
            revision: revision.try_into()?,
            change: change.clone(),
        };
        sqlx::query("INSERT INTO member_notices(notice,creation,revision,lifetime,identity,address,home,local,body,expires)
            VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(creation,revision,lifetime,home) DO NOTHING")
            .bind(notice.id.0.as_slice()).bind(channel.creation.0.as_slice()).bind(revision)
            .bind(user.incarnation.0.as_slice()).bind(user.identity.as_slice())
            .bind(address).bind(home).bind(local).bind(serde_json::to_vec(&notice)?).bind(expiry)
            .execute(&mut *conn).await?;
    }
    Ok(())
}

impl Db {
    /// Return only the oldest pending notice. Acknowledging it reveals
    /// the next. A wrong account, revision or out-of-order ack changes
    /// nothing, even if it supplies a genuine notice id.
    pub(crate) async fn next_notice(
        &self,
        user: i64,
        ack: Option<(Id, u64)>,
    ) -> anyhow::Result<Option<ServerMessage>> {
        let mut tx = if ack.is_some() {
            self.begin_write().await?
        } else {
            self.pool.begin().await?
        };
        let Some(row)=sqlx::query("SELECT a.incarnation,u.identity FROM account_lifetimes a JOIN users u ON u.id=a.account
            WHERE u.id=? AND u.identity IS NOT NULL AND NOT u.disabled AND NOT u.pending")
            .bind(user).fetch_optional(&mut *tx).await? else {return Ok(None)};
        let identity: IdentityInfo = serde_json::from_str(row.try_get("identity")?)?;
        let lifetime = row.try_get::<&[u8], _>("incarnation")?;
        if let Some((id, revision)) = ack {
            let Ok(revision) = i64::try_from(revision) else {
                return Ok(None);
            };
            let done=sqlx::query("DELETE FROM member_notices WHERE notice=?1 AND revision=?2
                AND sequence=(SELECT MIN(sequence) FROM member_notices WHERE local AND lifetime=?3 AND identity=?4 AND (expires IS NULL OR expires>?5))")
                .bind(id.0.as_slice()).bind(revision).bind(lifetime).bind(&identity.identity_key).bind(now()).execute(&mut *tx).await?;
            if done.rows_affected() != 1 {
                return Ok(None);
            }
        }
        let data: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT body FROM member_notices WHERE local AND lifetime=? AND identity=?
            AND (expires IS NULL OR expires>?) ORDER BY sequence LIMIT 1",
        )
        .bind(lifetime)
        .bind(&identity.identity_key)
        .bind(now())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some(bytes) = data else { return Ok(None) };
        let notice = serde_json::from_slice(&bytes)?;
        Ok(Some(ServerMessage::AccountControl {
            answer: Box::new(AccountResult::Change { notice }),
        }))
    }
}

/// Capture only the newly unblocked queue heads while still holding
/// the write. A disconnected account can recover the same id at login.
pub(super) async fn ready(
    conn: &mut SqliteConnection,
    after: i64,
) -> anyhow::Result<Vec<(i64, ServerMessage)>> {
    waiting(conn, after, None).await
}

impl Db {
    /// A group change can lapse several grants. Wake each affected local
    /// account at its oldest unacknowledged notice, in delivery order.
    pub(crate) async fn room_notices(
        &self,
        room: &str,
    ) -> anyhow::Result<Vec<(i64, ServerMessage)>> {
        waiting(&mut *self.pool.acquire().await?, 0, Some(room)).await
    }
}

async fn waiting(
    conn: &mut SqliteConnection,
    after: i64,
    room: Option<&str>,
) -> anyhow::Result<Vec<(i64, ServerMessage)>> {
    let rows=sqlx::query("SELECT a.account,u.identity,n.identity AS expected,n.body FROM member_notices n
        JOIN account_lifetimes a ON a.incarnation=n.lifetime JOIN users u ON u.id=a.account
        WHERE n.local AND n.sequence>?1 AND NOT u.disabled AND u.identity IS NOT NULL
        AND (n.expires IS NULL OR n.expires>?2)
        AND (?3 IS NULL OR n.creation=(SELECT h.creation FROM authority_heads h JOIN channels c
            ON h.channel=c.id WHERE c.room_id=?3))
        AND NOT EXISTS(SELECT 1 FROM member_notices b WHERE b.local AND b.lifetime=n.lifetime
            AND b.identity=n.identity AND b.sequence<n.sequence AND (b.expires IS NULL OR b.expires>?2))")
        .bind(after).bind(now()).bind(room).fetch_all(conn).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let Ok(info) = serde_json::from_str::<IdentityInfo>(r.try_get("identity")?) else {
            continue;
        };
        if info.identity_key != r.try_get::<&[u8], _>("expected")? {
            continue;
        }
        let notice = serde_json::from_slice(r.try_get("body")?)?;
        out.push((
            r.try_get("account")?,
            ServerMessage::AccountControl {
                answer: Box::new(AccountResult::Change { notice }),
            },
        ));
    }
    Ok(out)
}

pub(crate) fn deliver(state: &AppState, messages: Vec<(i64, ServerMessage)>) {
    let mut hub = state.hub.lock();
    for (user, msg) in messages {
        hub.send_first_party(user, &msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_e2ee::AccountSecret;
    use hermod_proto::moderation::{Admin, ChannelState, Level, NextRoster};

    fn unpack(msg: ServerMessage) -> MemberNotice {
        let ServerMessage::AccountControl { answer } = msg else {
            panic!("expected an account answer")
        };
        let AccountResult::Change { notice } = *answer else {
            panic!("expected a channel notice")
        };
        notice
    }

    #[tokio::test]
    async fn only_the_entitled_account_can_acknowledge_an_ordered_notice_after_deletion()
    -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let kim = db.create_user("Kim", "a password").await?.id;
        let ana = db.create_user("Ana", "another password").await?.id;
        let key = AccountSecret::generate();
        db.set_identity(kim, &key.identity_info()).await?;
        db.set_identity(ana, &AccountSecret::generate().identity_info())
            .await?;
        let admin = Admin {
            address: "kim@example.org".into(),
            level: Level::Owner,
            key: key.identity_key(),
        };
        let state = ChannelState::start(
            "den",
            key.sign_roster(&NextRoster::first("den").roster(vec![admin])),
        )
        .unwrap();
        sqlx::query("INSERT INTO channels(room_id,state) VALUES('den',?)")
            .bind(serde_json::to_string(&state)?)
            .execute(&db.pool)
            .await?;
        db.reconcile_authority("example.org").await?;
        db.note_member("den", ana).await?;
        let mut tx = db.begin_write().await?;
        sqlx::query("UPDATE channel_controls SET locked=1")
            .execute(&mut *tx)
            .await?;
        record(&mut tx, "den", Some(MemberReason::JoinLimit)).await?;
        let messages = ready(&mut tx, 0).await?;
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].0, kim);
        let locked = unpack(messages.into_iter().next().unwrap().1);
        assert!(matches!(
            locked.change,
            ChannelNotice::ChannelChanged {
                listed: false,
                joins_locked: true,
                ..
            }
        ));
        assert!(Db::close_in(&mut tx, "den").await?.is_some());
        tx.commit().await?;
        db.migrate().await?;
        let ack = Some((locked.id, locked.revision));
        assert!(db.next_notice(ana, ack).await?.is_none());
        assert!(
            db.next_notice(kim, Some((locked.id, locked.revision + 1)))
                .await?
                .is_none()
        );
        assert_eq!(unpack(db.next_notice(kim, None).await?.unwrap()), locked);
        let terminal = unpack(db.next_notice(kim, ack).await?.unwrap());
        assert_eq!(terminal.channel, locked.channel);
        assert_eq!(terminal.revision, locked.revision + 1);
        assert!(matches!(
            terminal.change,
            ChannelNotice::ChannelEnded { .. }
        ));
        assert!(db.next_notice(kim, ack).await?.is_none());
        assert_eq!(unpack(db.next_notice(kim, None).await?.unwrap()), terminal);
        assert!(
            db.next_notice(kim, Some((terminal.id, terminal.revision)))
                .await?
                .is_none()
        );
        assert!(db.next_notice(kim, None).await?.is_none());
        Ok(())
    }
}
