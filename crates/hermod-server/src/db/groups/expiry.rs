//! The device signs the admission. The host independently preserves the
//! issuer, the original signed terms and the accepted head before the
//! membership can be renewed or deleted.
use super::{channels::Rules, live::Live, *};
use crate::db::Guest;
use hermod_proto::{
    JoinNote, TicketRecord,
    control::Authority,
    guest::{History, Link},
    moderation::SignedRoster,
    proposed::Cause,
    same_address,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::db) struct Origin {
    room: String,
    authority: Authority,
    roster: SignedRoster,
    member: Option<Admission>,
}

impl Origin {
    pub(in crate::db) fn inviter(&self, room: &str, ticket: &TicketRecord) -> Option<&[u8]> {
        let issuer = self.member.as_ref()?;
        (self.room == room
            && issuer.group.room == room
            && same_address(&ticket.by, &issuer.account.address))
        .then_some(issuer.account.identity.as_slice())
    }
}

/// Invalidate even a cached same-epoch proposal when a new entitlement
/// intervenes. The old source still holds the room while it is disputed.
pub(in crate::db) async fn replaced(
    conn: &mut SqliteConnection,
    room: &str,
    address: &str,
    permits: &permits::Permits,
) -> anyhow::Result<()> {
    if sqlx::query(
        "UPDATE group_admissions SET guest_wait=1,guest_proof=NULL
        WHERE room=? AND address=? AND guest_proof IS NOT NULL",
    )
    .bind(room)
    .bind(address)
    .execute(&mut *conn)
    .await?
    .rows_affected()
        > 0
    {
        permits.pause(room);
        if let Some(mut live) = Live::load(conn, room).await? {
            live.bump(conn).await?;
        }
    }
    Ok(())
}

pub(in crate::db) async fn origin(
    conn: &mut SqliteConnection,
    room: &str,
    ticket: &TicketRecord,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(row) = sqlx::query("SELECT h.host,h.creation,h.origin FROM authority_heads h
        JOIN channels c ON h.channel=c.id WHERE c.room_id=? AND c.name IS NULL AND h.status='verified'")
        .bind(room).fetch_optional(&mut *conn).await? else {return Ok(None)};
    let channel = Channel {
        host: row.try_get("host")?,
        creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
        origin_hash: row.try_get::<&[u8], _>("origin")?.try_into()?,
    };
    let Some(rules) = Rules::read(conn, room, &channel).await? else {
        return Ok(None);
    };
    let staff = rules
        .state
        .admins(None)
        .context("Missing invitation authority")?;
    let member = if staff.roster.level_of(&ticket.by).is_some() {
        None
    } else {
        let policy = rules.state.rules_for(room, None);
        if policy.is_some_and(|p| {
            p.no_member_invites
                || !p.allows(&ticket.by)
                || (!ticket.listener && p.lists_listener(&ticket.by))
        }) {
            return Ok(None);
        }
        let Some(live) = Live::load(conn, room).await? else {
            return Ok(None);
        };
        let Some(issuer) = live.places.into_iter().find(|p| {
            same_address(&p.account.address, &ticket.by) && ticket.holds(room, &p.account.identity)
        }) else {
            return Ok(None);
        };
        let permitted:bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM account_places p
            JOIN channels c ON p.channel=c.id WHERE c.room_id=? AND p.lifetime=? AND p.identity=? AND p.guest_until IS NULL)")
            .bind(room).bind(issuer.account.incarnation.0.as_slice()).bind(issuer.account.identity.as_slice())
            .fetch_one(&mut *conn).await?;
        if !permitted {
            return Ok(None);
        }
        Some(issuer)
    };
    Ok(Some(serde_json::to_vec(&Origin {
        room: room.into(),
        authority: rules.head,
        roster: rules.roster,
        member,
    })?))
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Pass {
    origin: Origin,
    note: JoinNote,
    until: i64,
}

impl Pass {
    fn read(row: &sqlx::sqlite::SqliteRow) -> Option<Self> {
        let origin = serde_json::from_slice(row.try_get::<&[u8], _>("guest_origin").ok()?).ok()?;
        let ticket = serde_json::from_str(row.try_get("join_ticket").ok()?).ok()?;
        let accept: hermod_proto::JoinAccept =
            serde_json::from_str(row.try_get("join_accept").ok()?).ok()?;
        let until = row.try_get("guest_until").ok()?;
        if !accept.is_guest()
            || accept.until().abs_diff(u64::try_from(until).ok()?) > hermod_proto::GUEST_ACCEPT_SKEW
        {
            return None;
        }
        Some(Self {
            origin,
            note: JoinNote {
                ticket: Some(ticket),
                accept: Some(accept),
            },
            until,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    user: i64,
    pass: Pass,
    head: Signed<Head>,
    admission: Signed<Link>,
}

impl Stored {
    fn cause(&self) -> Cause {
        Cause::GuestEnded {
            admission: self.admission.clone(),
            authority: self.pass.origin.authority.clone(),
        }
    }
    fn verifies(&self, place: &Admission, current: &Rules, now: Option<u64>) -> bool {
        let origin = &self.pass.origin;
        let Some(head) = self.head.open(&place.device_key) else {
            return false;
        };
        if head.actor != *place
            || head.channel != current.head.channel
            || !current.head.private
            || self.admission.for_head(&self.head, &head).is_none()
        {
            return false;
        }
        let h = History {
            place,
            head: self.head.digest(),
            room_at_issue: &origin.room,
            authority: &origin.authority,
            roster: &origin.roster,
            member_issuer: origin.member.as_ref(),
            current: &current.state,
            effective: self.pass.note.accept.as_ref(),
        };
        match now {
            Some(t) => self.cause().covers_guest(&h, &self.pass.note, t),
            None => h.matches(&self.admission, &self.pass.note),
        }
    }
}

async fn membership(
    conn: &mut SqliteConnection,
    room: &str,
    user: i64,
) -> anyhow::Result<Option<sqlx::sqlite::SqliteRow>> {
    Ok(sqlx::query(
        "SELECT guest_origin,join_ticket,join_accept,guest_until,kept_by FROM channel_members
        WHERE room=? AND user_id=?",
    )
    .bind(room)
    .bind(user)
    .fetch_optional(conn)
    .await?)
}

/// Called inside the same transaction as the accepted public tree.
pub(super) async fn admit(
    conn: &mut SqliteConnection,
    user: i64,
    signed: &Signed<Head>,
    head: &Head,
    link: Option<Signed<Link>>,
) -> anyhow::Result<bool> {
    let place = &head.actor;
    let room = &place.group.room;
    let row = membership(conn, room, user).await?;
    let Some(row) = row.filter(|r| r.get::<Option<i64>, _>("guest_until").is_some()) else {
        let opened = link.as_ref().and_then(|l| l.for_head(signed, head));
        if link.is_some() && opened.is_none() {
            return Ok(false);
        }
        return places::guest_terms(conn, place, opened.as_ref()).await;
    };
    let (Some(pass), Some(admission)) = (Pass::read(&row), link) else {
        return Ok(false);
    };
    let Some(current) = Rules::read(conn, room, &head.channel).await? else {
        return Ok(false);
    };
    let record = Stored {
        user,
        pass,
        head: signed.clone(),
        admission,
    };
    if !record.verifies(place, &current, None) || record.pass.until <= crate::history::now() {
        return Ok(false);
    }
    let result = sqlx::query(
        "UPDATE group_admissions SET guest_proof=? WHERE room=? AND leaf=? AND admission=?",
    )
    .bind(serde_json::to_vec(&record)?)
    .bind(room)
    .bind(place.leaf)
    .bind(serde_json::to_vec(place)?)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

async fn stored(conn: &mut SqliteConnection, place: &Admission) -> anyhow::Result<Option<Stored>> {
    let bytes: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT guest_proof FROM group_admissions WHERE room=? AND leaf=? AND admission=?",
    )
    .bind(&place.group.room)
    .bind(place.leaf)
    .bind(serde_json::to_vec(place)?)
    .fetch_optional(conn)
    .await?
    .flatten();
    Ok(bytes.and_then(|v| serde_json::from_slice(&v).ok()))
}

/// A fresh membership or a changed authority prevents reusing a saved
/// cause. Its presence in the database still keeps the room paused.
pub(super) async fn verified(
    conn: &mut SqliteConnection,
    live: &Live,
    place: &Admission,
    cause: &Cause,
    roster: &SignedRoster,
) -> anyhow::Result<bool> {
    let Some(record) = stored(conn, place).await? else {
        return Ok(false);
    };
    let Some(current) = Rules::load(conn, live).await? else {
        return Ok(false);
    };
    Ok(record.cause() == *cause
        && record.pass.origin.roster == *roster
        && membership(conn, &place.group.room, record.user)
            .await?
            .is_none()
        && record.verifies(place, &current, Some(u64::try_from(crate::history::now())?)))
}

pub(in crate::db) async fn end(
    conn: &mut SqliteConnection,
    guest: &Guest,
    now: i64,
    permits: &permits::Permits,
) -> anyhow::Result<bool> {
    let room = &guest.room;
    let Some(row) = membership(conn, room, guest.user_id).await? else {
        return Ok(false);
    };
    if guest.until > now
        || row.try_get::<Option<i64>, _>("guest_until")? != Some(guest.until)
        || row
            .try_get::<Option<&str>, _>("join_accept")?
            .and_then(|s| serde_json::from_str(s).ok())
            != guest.accept
    {
        return Ok(false);
    }
    let Some(mut live) = Live::load(conn, room).await? else {
        return Ok(true);
    };
    let targets: Vec<_> = live
        .places
        .iter()
        .filter(|p| same_address(&p.account.address, &guest.address))
        .collect();
    if targets.is_empty() {
        return Ok(true);
    }
    let pass = Pass::read(&row);
    let rules = Rules::load(conn, &live).await?;
    let mut ready = Vec::new();
    for place in &targets {
        let (Some(record), Some(current)) = (stored(conn, place).await?, rules.as_ref()) else {
            break;
        };
        if record.user != guest.user_id
            || pass.as_ref() != Some(&record.pass)
            || row.try_get::<Option<&str>, _>("kept_by")?.is_some()
            || !record.verifies(place, current, Some(u64::try_from(now)?))
        {
            break;
        }
        ready.push(record);
    }
    let complete = ready.len() == targets.len();
    let mut changed = false;
    for place in &targets {
        changed |= sqlx::query("UPDATE group_admissions SET guest_wait=?1 WHERE room=?2 AND leaf=?3 AND guest_wait!=?1")
            .bind(!complete).bind(room).bind(place.leaf).execute(&mut *conn).await?.rows_affected()>0;
    }
    if complete {
        for (place, record) in targets.into_iter().zip(ready) {
            let digest = Digest::of("expired guest admission", &[&record.admission.digest().0]);
            channels::record(
                conn,
                place,
                digest,
                Id::fresh(),
                record.cause(),
                &record.pass.origin.roster,
            )
            .await?;
        }
    }
    if complete || changed {
        permits.pause(room);
        live.bump(conn).await?;
    }
    Ok(complete)
}

/// Do the role and epoch checks inside the writer as well as on the
/// connection. A signed keep arriving before the sweep wins atomically.
pub(in crate::db) async fn keep(
    conn: &mut SqliteConnection,
    guest: &Guest,
    signed: Option<&hermod_proto::due::SignedChannelAction>,
    permits: &permits::Permits,
) -> anyhow::Result<bool> {
    let room = &guest.room;
    let Some(mut live) = Live::load(conn, room).await? else {
        return Ok(true);
    };
    let (Some(accept), Some(rules)) = (&guest.accept, Rules::load(conn, &live).await?) else {
        return Ok(false);
    };
    let kept = places::Kept {
        room: room.clone(),
        state: rules.state,
        action: signed.cloned(),
    };
    if !rules.head.private
        || !kept.valid(accept)
        || !same_address(&guest.address, &accept.address)
        || signed.is_some_and(|s| {
            s.action.group != live.at.group.group
                || s.action.epoch != live.at.epoch
                || s.action.at.abs_diff(crate::history::now() as u64)
                    > hermod_proto::due::ACTION_SKEW_SECONDS
        })
    {
        return Ok(false);
    }
    places::retain_guest(conn, guest.user_id, accept, kept).await?;
    sqlx::query(
        "UPDATE group_admissions SET guest_wait=0,guest_proof=NULL WHERE room=? AND address=?",
    )
    .bind(room)
    .bind(&guest.address)
    .execute(&mut *conn)
    .await?;
    permits.pause(room);
    live.bump(conn).await?;
    Ok(true)
}
