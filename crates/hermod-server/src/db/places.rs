//! Evidence for local ticket admissions. A capacity row can disappear
//! while the signed place continues. A move changes the room in which
//! we enforce it, never the room against which signatures are checked.

use hermod_proto::{
    IdentityInfo, JoinAccept, TicketRecord,
    binding::{Account, Id},
    moderation::ChannelState,
    same_address,
};
use sqlx::{Row, SqliteConnection};

#[derive(serde::Serialize, serde::Deserialize)]
struct Admission {
    room: String,
    creation: Id,
    issuer: Vec<u8>,
    roster: Vec<u8>,
    listener: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Evidence {
    accept: JoinAccept,
    ticket: TicketRecord,
}

impl Evidence {
    fn valid(&self, place: &Admission, who: &Account) -> bool {
        same_address(&self.accept.address, &who.address)
            && self.accept.holds(&place.room, &who.identity)
            && self.ticket.taken_with(&place.room, &self.accept)
            && self.ticket.holds(&place.room, &place.issuer)
            && (!self.accept.listener || place.listener)
    }
}

/// Capture only an existing admission signed by both sides, against
/// the verified authority at admission. A missing proof grants nothing.
pub(super) async fn recover(
    conn: &mut SqliteConnection,
    room: &str,
    user: Option<i64>,
) -> anyhow::Result<()> {
    let Some(row) = sqlx::query(
        "SELECT c.id,c.state,h.creation,h.host,h.roster,x.revision FROM channels c
        JOIN authority_heads h ON c.id=h.channel JOIN channel_controls x ON c.id=x.channel
        WHERE c.room_id=? AND h.status='verified'",
    )
    .bind(room)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(());
    };
    let channel: i64 = row.try_get("id")?;
    let host: &str = row.try_get("host")?;
    let state: ChannelState =
        super::succession::restore(conn, room, serde_json::from_str(row.try_get("state")?)?)
            .await?;
    let Some(admins) = state.admins(None) else {
        return Ok(());
    };
    let rules = state.rules_for(room, None);
    let members=sqlx::query("SELECT m.join_accept,m.join_ticket,m.listener,m.guest_until,a.incarnation,u.identity,u.name_key
        FROM channel_members m JOIN users u ON m.user_id=u.id JOIN account_lifetimes a ON a.account=u.id
        WHERE m.room=?1 AND (?2 IS NULL OR m.user_id=?2) AND m.join_accept IS NOT NULL AND m.join_ticket IS NOT NULL
        AND u.identity IS NOT NULL AND NOT u.pending AND NOT a.fenced")
        .bind(room).bind(user).fetch_all(&mut *conn).await?;
    for m in members {
        let (Ok(accept), Ok(ticket), Ok(identity)) = (
            serde_json::from_str::<JoinAccept>(m.try_get("join_accept")?),
            serde_json::from_str::<TicketRecord>(m.try_get("join_ticket")?),
            serde_json::from_str::<IdentityInfo>(m.try_get("identity")?),
        ) else {
            continue;
        };
        let Some(issuer) = admins
            .roster
            .admins
            .iter()
            .find(|a| same_address(&a.address, &ticket.by))
        else {
            continue;
        };
        let Ok(key) = identity.identity_key.try_into() else {
            continue;
        };
        let who = Account {
            address: format!("{}@{host}", m.try_get::<&str, _>("name_key")?),
            identity: key,
            incarnation: Id(m.try_get::<&[u8], _>("incarnation")?.try_into()?),
        };
        let place = Admission {
            room: room.to_owned(),
            creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
            issuer: issuer.key.clone(),
            roster: row.try_get("roster")?,
            listener: m.try_get("listener")?,
        };
        let proof = Evidence { accept, ticket };
        if !proof.valid(&place, &who) || rules.as_ref().is_some_and(|p| !p.allows(&who.address)) {
            continue;
        }
        let mut until = m.try_get::<Option<i64>, _>("guest_until")?;
        if proof.accept.is_guest() {
            let Ok(end) = i64::try_from(proof.accept.until()) else {
                continue;
            };
            until = Some(until.unwrap_or(end).min(end));
        }
        if until.is_some_and(|u| u <= crate::history::now()) {
            continue;
        }
        sqlx::query("INSERT INTO account_places(channel,address,lifetime,identity,place,evidence,guest_until,revision)
            VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(channel,address) DO NOTHING")
            .bind(channel).bind(&who.address).bind(who.incarnation.0.as_slice()).bind(who.identity.as_slice())
            .bind(serde_json::to_vec(&place)?).bind(serde_json::to_vec(&proof)?)
            .bind(until).bind(row.try_get::<i64,_>("revision")?).execute(&mut *conn).await?;
    }
    Ok(())
}

/// Capture the exact existing, non-guest place at final closure. A
/// suspended successor inherits the channel with the suspension intact.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Proven {
    admission: Admission,
    evidence: Evidence,
}

impl Proven {
    pub(super) fn valid(&self, creation: Id, who: &Account) -> bool {
        self.admission.creation == creation
            && !self.evidence.accept.is_guest()
            && self.evidence.valid(&self.admission, who)
    }
}

pub(super) async fn succession(
    conn: &mut SqliteConnection,
    id: i64,
    who: &Account,
) -> anyhow::Result<Proven> {
    let r = sqlx::query(
        "SELECT p.place,p.evidence FROM account_places p
        JOIN account_lifetimes a ON a.incarnation=p.lifetime
        WHERE p.channel=? AND p.lifetime=? AND p.identity=? AND p.address=?
        AND NOT a.fenced AND p.guest_until IS NULL",
    )
    .bind(id)
    .bind(who.incarnation.0.as_slice())
    .bind(who.identity.as_slice())
    .bind(&who.address)
    .fetch_one(conn)
    .await?;
    Ok(Proven {
        admission: serde_json::from_slice(r.try_get("place")?)?,
        evidence: serde_json::from_slice(r.try_get("evidence")?)?,
    })
}

/// Live standing and policy are independent of the original ticket.
/// A continuing local co-owner can also accept a public handoff.
pub(super) async fn eligible(
    conn: &mut SqliteConnection,
    channel: i64,
    who: &Account,
) -> anyhow::Result<bool> {
    admitted(conn, channel, who, false).await
}

/// A live guest may participate but may never take ownership.
pub(super) async fn admitted(
    conn: &mut SqliteConnection,
    channel: i64,
    who: &Account,
    allow_guest: bool,
) -> anyhow::Result<bool> {
    let Some(row)=sqlx::query("SELECT h.creation,p.place,p.evidence,p.guest_until,
        EXISTS(SELECT 1 FROM channel_owners o WHERE o.channel=h.channel AND o.active AND o.incarnation=a.incarnation AND o.identity=?3) AS owner
        FROM account_lifetimes a JOIN users u ON u.id=a.account JOIN authority_heads h ON h.channel=?1
        LEFT JOIN account_places p ON p.channel=h.channel AND p.lifetime=a.incarnation AND p.identity=?3
        WHERE a.incarnation=?2 AND NOT a.fenced AND NOT u.disabled AND u.suspended_until<=?4 AND h.status='verified'")
        .bind(channel).bind(who.incarnation.0.as_slice()).bind(who.identity.as_slice()).bind(crate::history::now())
        .fetch_optional(conn).await? else {return Ok(false)};
    if row.try_get::<bool, _>("owner")? {
        return Ok(true);
    }
    let Some(saved) = row.try_get::<Option<&[u8]>, _>("place")? else {
        return Ok(false);
    };
    let admission: Admission = serde_json::from_slice(saved)?;
    let proof: Evidence = serde_json::from_slice(row.try_get("evidence")?)?;
    let guest = match row.try_get::<Option<i64>, _>("guest_until")? {
        None => !proof.accept.is_guest(),
        Some(end) => {
            allow_guest
                && end > crate::history::now()
                && (!proof.accept.is_guest() || proof.accept.until() > crate::history::now() as u64)
        }
    };
    Ok(guest
        && admission.creation.0 == row.try_get::<&[u8], _>("creation")?
        && proof.valid(&admission, who))
}

pub(super) async fn revoke(
    conn: &mut SqliteConnection,
    user: i64,
    room: Option<&str>,
) -> anyhow::Result<bool> {
    Ok(sqlx::query("DELETE FROM account_places WHERE lifetime=(SELECT incarnation FROM account_lifetimes WHERE account=?1)
        AND (?2 IS NULL OR channel=(SELECT id FROM channels WHERE room_id=?2))")
        .bind(user).bind(room).execute(conn).await?.rows_affected()>0)
}
