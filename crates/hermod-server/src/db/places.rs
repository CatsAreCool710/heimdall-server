//! Evidence for private tickets and confirmed public self-joins. A capacity row can disappear
//! while the signed place continues. A move changes the room in which
//! we enforce it, never the room against which signatures are checked.

use hermod_proto::{
    IdentityInfo, JoinAccept, TicketRecord,
    binding::{Account, Admission as Leaf, Channel, Id, Membership, Operation},
    moderation::ChannelState,
    record::Signed,
    restart::Head,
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
    kept: Option<Kept>,
}

/// Saved only after checking the roster against the channel head in
/// the same write. Keep this independent of a later Listener action.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Kept {
    pub room: String,
    pub state: ChannelState,
    pub action: Option<hermod_proto::due::SignedChannelAction>,
}

impl Kept {
    pub(super) fn valid(&self, accept: &JoinAccept) -> bool {
        let Some(staff) = self.state.admins(None) else {
            return false;
        };
        let roster = staff.roster;
        match &self.action {
            Some(signed) => signed.open(&self.room).is_some_and(|action| {
                action.kind == hermod_proto::due::ActionKind::KeepGuest
                    && same_address(&action.account, &accept.address)
                    && action.at.saturating_add(hermod_proto::GUEST_ACCEPT_SKEW) >= accept.at
                    && roster.admins.iter().any(|a| {
                        a.key == signed.by && a.level >= hermod_proto::moderation::Level::Admin
                    })
            }),
            None => roster.level_of(&accept.address).is_some(),
        }
    }
}

pub(super) async fn retain_guest(
    conn: &mut SqliteConnection,
    user: i64,
    accept: &JoinAccept,
    kept: Kept,
) -> anyhow::Result<()> {
    let Some(row) = sqlx::query(
        "SELECT p.channel,p.evidence,p.lifetime FROM account_places p
        JOIN channels c ON p.channel=c.id
        WHERE c.room_id=?1 AND p.guest_until IS NOT NULL AND
        (EXISTS(SELECT 1 FROM account_lifetimes a WHERE a.account=?2 AND p.lifetime=a.incarnation)
        OR EXISTS(SELECT 1 FROM remote_members m JOIN remote_device_lists d ON d.address=m.address
            WHERE -m.id=?2 AND p.address=d.address AND p.lifetime=d.lifetime AND p.identity=d.identity))",
    )
    .bind(&kept.room)
    .bind(user)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(());
    };
    let mut evidence: Evidence = serde_json::from_slice(row.try_get("evidence")?)?;
    anyhow::ensure!(
        evidence.accept == *accept && kept.valid(accept),
        "Stale guest place"
    );
    evidence.kept = Some(kept);
    sqlx::query(
        "UPDATE account_places SET guest_until=NULL,evidence=? WHERE channel=? AND lifetime=?",
    )
    .bind(serde_json::to_vec(&evidence)?)
    .bind(row.try_get::<i64, _>("channel")?)
    .bind(row.try_get::<&[u8], _>("lifetime")?)
    .execute(conn)
    .await?;
    Ok(())
}

impl Evidence {
    fn valid(&self, place: &Admission, who: &Account) -> bool {
        same_address(&self.accept.address, &who.address)
            && self.accept.holds(&place.room, &who.identity)
            && self.ticket.taken_with(&place.room, &self.accept)
            && self.ticket.holds(&place.room, &place.issuer)
            && self.kept.as_ref().is_none_or(|k| k.valid(&self.accept))
            && (!self.accept.listener || place.listener)
    }
}

/// A kept guest may still have the original invitation in the join
/// note. It no longer authorizes an expiry. A missing capacity row
/// cannot silently discard a continuing place's restrictions.
pub(super) async fn guest_terms(
    conn: &mut SqliteConnection,
    place: &Leaf,
    link: Option<&hermod_proto::guest::Link>,
) -> anyhow::Result<bool> {
    let Some(row) = sqlx::query(
        "SELECT p.guest_until,p.evidence FROM account_places p
        JOIN channels c ON c.id=p.channel WHERE c.room_id=? AND c.name IS NULL
        AND p.address=? AND p.lifetime=? AND p.identity=?",
    )
    .bind(&place.group.room)
    .bind(&place.account.address)
    .bind(place.account.incarnation.0.as_slice())
    .bind(place.account.identity.as_slice())
    .fetch_optional(conn)
    .await?
    else {
        return Ok(link.is_none());
    };
    if row.try_get::<Option<i64>, _>("guest_until")?.is_some() {
        return Ok(false);
    }
    let Some(link) = link else { return Ok(true) };
    let proof: Evidence = serde_json::from_slice(row.try_get("evidence")?)?;
    Ok(proof.kept.is_some_and(|k| k.valid(&proof.accept))
        && hermod_proto::guest::Link::terms(&hermod_proto::JoinNote {
            ticket: Some(proof.ticket),
            accept: Some(proof.accept),
        }) == Some(link.terms))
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
        WHERE c.room_id=? AND c.name IS NULL AND h.status='verified'",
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
    let members=sqlx::query("SELECT m.join_accept,m.join_ticket,m.listener,m.guest_until,m.guest_origin,
            a.incarnation,u.identity,u.name_key,NULL AS remote,NULL AS remote_key
        FROM channel_members m JOIN users u ON m.user_id=u.id JOIN account_lifetimes a ON a.account=u.id
        WHERE m.room=?1 AND (?2 IS NULL OR m.user_id=?2) AND m.join_accept IS NOT NULL AND m.join_ticket IS NOT NULL
        AND u.identity IS NOT NULL AND NOT u.pending AND NOT a.fenced
        UNION ALL
        SELECT m.join_accept,m.join_ticket,m.listener,m.guest_until,m.guest_origin,
            d.lifetime,NULL,NULL,d.address,d.identity
        FROM channel_members m JOIN remote_members r ON m.user_id=-r.id
        JOIN remote_device_lists d ON d.address=r.address
        WHERE m.room=?1 AND m.user_id=?2 AND m.join_accept IS NOT NULL AND m.join_ticket IS NOT NULL")
        .bind(room).bind(user).fetch_all(&mut *conn).await?;
    for m in members {
        let (Ok(accept), Ok(ticket)) = (
            serde_json::from_str::<JoinAccept>(m.try_get("join_accept")?),
            serde_json::from_str::<TicketRecord>(m.try_get("join_ticket")?),
        ) else {
            continue;
        };
        let origin = m
            .try_get::<Option<&[u8]>, _>("guest_origin")?
            .and_then(|bytes| serde_json::from_slice::<super::groups::expiry::Origin>(bytes).ok());
        let staff = admins
            .roster
            .admins
            .iter()
            .find(|a| same_address(&a.address, &ticket.by))
            .map(|a| a.key.as_slice());
        // An ordinary member invitation has no guest expiry record.
        // Check its maker against the occupied group and effective
        // rules in this write. Never infer an issuer from the directory
        // or manufacture a missing guest proof on a later refresh.
        let origin = if staff.is_none() && !accept.is_guest() {
            // Recovery also runs inside the federation binding handler.
            // Keep the nested public group load off its worker stack,
            // including for staff links that never take this branch.
            Box::pin(super::groups::expiry::origin(conn, room, &ticket)).await?
        } else {
            origin
        };
        let Some(issuer) = staff.or_else(|| origin.as_ref()?.inviter(room, &ticket)) else {
            continue;
        };
        let (address, key) = if let Some(remote) = m.try_get::<Option<&str>, _>("remote")? {
            if hermod_proto::account_of_server(remote, host).is_some() {
                continue;
            }
            (
                remote.to_owned(),
                m.try_get::<&[u8], _>("remote_key")?.try_into()?,
            )
        } else {
            let Ok(identity) = serde_json::from_str::<IdentityInfo>(m.try_get("identity")?) else {
                continue;
            };
            let Ok(key) = identity.identity_key.try_into() else {
                continue;
            };
            (format!("{}@{host}", m.try_get::<&str, _>("name_key")?), key)
        };
        let who = Account {
            address,
            identity: key,
            incarnation: Id(m.try_get::<&[u8], _>("incarnation")?.try_into()?),
        };
        let place = Admission {
            room: room.to_owned(),
            creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
            issuer: issuer.to_vec(),
            roster: row.try_get("roster")?,
            listener: m.try_get("listener")?,
        };
        let proof = Evidence {
            accept,
            ticket,
            kept: None,
        };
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

/// A public place needs neither a ticket nor any room-sealed bytes.
/// Retain the certified admission and signed head checked at the
/// accepted MLS transition. A later key rotation preserves the place.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct PublicProof {
    membership: Membership,
    head: Signed<Head>,
}

impl PublicProof {
    fn valid(&self, channel: &Channel, leaf: &Leaf, who: &Account) -> bool {
        let cert = &self.membership.cert;
        let Some(head) = self.head.open(&leaf.device_key) else {
            return false;
        };
        head.actor == *leaf
            && head.channel == *channel
            && head.previous.is_some()
            && head.attempt.operation == Operation::Join
            && head.attempt.base.checked_add(1) == Some(head.epoch)
            && leaf.admitted == Some(head.epoch)
            && head.attempt.group == leaf.group
            && leaf.group.valid()
            && leaf.account == *who
            && cert.address == who.address
            && self.membership.identity_key == who.identity
            && cert.device == leaf.device
            && cert.key == leaf.device_key
            && self
                .membership
                .valid_for(&leaf.group.room, &leaf.membership_key)
    }
}

pub(super) async fn confirm_public(
    conn: &mut SqliteConnection,
    channel: &Channel,
    leaf: &Leaf,
    membership: &Membership,
    head: Signed<Head>,
) -> anyhow::Result<()> {
    let proof = PublicProof {
        membership: membership.clone(),
        head,
    };
    let who = &leaf.account;
    anyhow::ensure!(proof.valid(channel, leaf, who), "Unverified admission");
    sqlx::query("INSERT INTO account_places(channel,address,lifetime,identity,place,evidence,guest_until,revision)
        SELECT c.id,?,?,?,?,?,NULL,x.revision FROM channels c JOIN authority_heads h ON h.channel=c.id
        JOIN channel_controls x ON c.id=x.channel
        WHERE c.name IS NOT NULL AND c.room_id=? AND h.creation=? AND h.host=? AND h.origin=? AND h.status='verified'
        ON CONFLICT(channel,address) DO NOTHING")
        .bind(&who.address).bind(who.incarnation.0.as_slice()).bind(who.identity.as_slice())
        .bind(serde_json::to_vec(leaf)?).bind(serde_json::to_vec(&proof)?)
        .bind(&leaf.group.room).bind(channel.creation.0.as_slice()).bind(&channel.host).bind(channel.origin_hash.as_slice())
        .execute(conn).await?;
    Ok(())
}

/// Capture the exact existing, non-guest place at final closure. A
/// suspended successor inherits the channel with the suspension intact.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Proven {
    pub(super) joined: Box<super::groups::Joined>,
    private: bool,
    admission: Vec<u8>,
    evidence: Vec<u8>,
}

impl Proven {
    pub(super) fn invitation(
        &self,
        channel: &Channel,
        who: &Account,
    ) -> anyhow::Result<Option<hermod_proto::record::Digest>> {
        use hermod_proto::restart::Basis;
        if !self.valid(channel, true, who)? {
            return Ok(None);
        }
        let admission: Admission = serde_json::from_slice(&self.admission)?;
        let evidence: Evidence = serde_json::from_slice(&self.evidence)?;
        Ok(
            match Basis::invitation(
                &admission.room,
                who,
                &admission.issuer,
                &evidence.ticket,
                &evidence.accept,
            ) {
                Some(Basis::Invitation { proof }) => Some(proof),
                _ => None,
            },
        )
    }

    pub(super) fn valid(
        &self,
        channel: &Channel,
        private: bool,
        who: &Account,
    ) -> anyhow::Result<bool> {
        if self.private != private
            || self
                .joined
                .member(channel)
                .ok()
                .is_none_or(|m| m.account() != who)
        {
            return Ok(false);
        }
        if private {
            let admission: Admission = serde_json::from_slice(&self.admission)?;
            let proof: Evidence = serde_json::from_slice(&self.evidence)?;
            Ok(admission.creation == channel.creation
                && (!proof.accept.is_guest() || proof.kept.is_some())
                && proof.valid(&admission, who))
        } else {
            let leaf: Leaf = serde_json::from_slice(&self.admission)?;
            let proof: PublicProof = serde_json::from_slice(&self.evidence)?;
            Ok(proof.valid(channel, &leaf, who))
        }
    }
}

pub(super) async fn succession(
    conn: &mut SqliteConnection,
    id: i64,
    channel: &Channel,
    who: &Account,
) -> anyhow::Result<Proven> {
    let r = sqlx::query(
        "SELECT p.place,p.evidence,c.name IS NULL AS private,c.room_id FROM account_places p JOIN channels c ON c.id=p.channel
        JOIN account_lifetimes a ON a.incarnation=p.lifetime
        WHERE p.channel=? AND p.lifetime=? AND p.identity=? AND p.address=?
        AND NOT a.fenced AND p.guest_until IS NULL",
    )
    .bind(id)
    .bind(who.incarnation.0.as_slice())
    .bind(who.identity.as_slice())
    .bind(&who.address)
    .fetch_one(&mut *conn)
    .await?;
    let joined = super::groups::Joined::load(conn, r.try_get("room_id")?, channel, who)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Missing occupied channel device"))?;
    Ok(Proven {
        joined: Box::new(joined),
        private: r.try_get("private")?,
        admission: r.try_get("place")?,
        evidence: r.try_get("evidence")?,
    })
}

/// Live standing and policy are independent of the original ticket.
/// A continuing local co-owner can also accept a public handoff.
pub(super) async fn eligible(
    conn: &mut SqliteConnection,
    channel: i64,
    who: &Account,
) -> anyhow::Result<bool> {
    let host = sqlx::query_scalar::<_, String>(
        "SELECT host FROM authority_heads WHERE channel=? AND status='verified'",
    )
    .bind(channel)
    .fetch_optional(&mut *conn)
    .await?;
    if !host.is_some_and(|h| who.at_home(&h)) {
        return Ok(false);
    }
    admitted(conn, channel, who, false).await
}

/// A live guest may participate but may never take ownership.
pub(super) async fn admitted(
    conn: &mut SqliteConnection,
    channel: i64,
    who: &Account,
    allow_guest: bool,
) -> anyhow::Result<bool> {
    let Some(row)=sqlx::query("SELECT h.creation,h.host,h.origin,c.name IS NULL AS private,p.place,p.evidence,p.guest_until,
        a.account IS NOT NULL AS local,
        EXISTS(SELECT 1 FROM channel_owners o WHERE o.channel=h.channel AND o.active AND o.incarnation=a.incarnation AND o.identity=?3 AND o.address=?5) AS owner
        FROM authority_heads h JOIN channels c ON c.id=h.channel
        LEFT JOIN account_lifetimes a ON a.incarnation=?2 LEFT JOIN users u ON u.id=a.account
        LEFT JOIN account_places p ON p.channel=h.channel AND p.lifetime=?2 AND p.identity=?3 AND p.address=?5
        WHERE h.channel=?1 AND h.status='verified' AND (
          (NOT a.fenced AND NOT u.disabled AND u.suspended_until<=?4) OR
          (a.account IS NULL AND NOT c.local AND EXISTS(SELECT 1 FROM remote_device_lists d
             WHERE d.lifetime=?2 AND d.identity=?3 AND d.address=?5)))")
        .bind(channel).bind(who.incarnation.0.as_slice()).bind(who.identity.as_slice()).bind(crate::history::now()).bind(&who.address)
        .fetch_optional(conn).await? else {return Ok(false)};
    if who.at_home(row.try_get("host")?) != row.try_get::<bool, _>("local")? {
        return Ok(false);
    }
    if row.try_get::<bool, _>("owner")? {
        return Ok(true);
    }
    let Some(saved) = row.try_get::<Option<&[u8]>, _>("place")? else {
        return Ok(false);
    };
    if !row.try_get::<bool, _>("private")? {
        let channel = Channel {
            host: row.try_get("host")?,
            creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
            origin_hash: row.try_get::<&[u8], _>("origin")?.try_into()?,
        };
        let leaf: Leaf = serde_json::from_slice(saved)?;
        let proof: PublicProof = serde_json::from_slice(row.try_get("evidence")?)?;
        return Ok(row.try_get::<Option<i64>, _>("guest_until")?.is_none()
            && proof.valid(&channel, &leaf, who));
    }
    let admission: Admission = serde_json::from_slice(saved)?;
    let proof: Evidence = serde_json::from_slice(row.try_get("evidence")?)?;
    let guest = match row.try_get::<Option<i64>, _>("guest_until")? {
        None => !proof.accept.is_guest() || proof.kept.is_some(),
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

/// Reconstruct the continuing place independently of any current tree.
/// A capacity row cannot prove that a private invitation was accepted.
pub(super) async fn continuing(
    conn: &mut SqliteConnection,
    room: &str,
    head: &hermod_proto::control::Authority,
    who: &Account,
) -> anyhow::Result<Option<hermod_proto::restart::Place>> {
    use hermod_proto::{
        control::Assignment,
        restart::{Basis, Place},
    };
    let Some(id) = sqlx::query_scalar::<_, i64>(
        "SELECT c.id FROM channels c JOIN authority_heads h ON h.channel=c.id
         WHERE c.room_id=? AND h.creation=? AND h.status='verified' AND c.suspended_at=0
         AND NOT EXISTS(SELECT 1 FROM channel_holds x WHERE x.channel=c.id)",
    )
    .bind(room)
    .bind(head.channel.creation.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    if !admitted(conn, id, who, true).await? {
        return Ok(None);
    }
    let place = |basis, listener, guest_until| {
        Some(Place {
            account: who.clone(),
            authority: head.clone(),
            basis,
            listener,
            guest_until,
        })
    };
    if let Some(row) = sqlx::query(
        "SELECT holding FROM channel_owners WHERE channel=? AND active
        AND address=? AND incarnation=? AND identity=?",
    )
    .bind(id)
    .bind(&who.address)
    .bind(who.incarnation.0.as_slice())
    .bind(who.identity.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    {
        let assignment = Assignment {
            owner: who.clone(),
            holding: Id(row.try_get::<&[u8], _>("holding")?.try_into()?),
        };
        return Ok(place(
            Basis::Owner {
                assignment,
                acceptance: head.transition.unwrap_or(head.roster),
            },
            false,
            None,
        ));
    }
    let Some(row) = sqlx::query(
        "SELECT place,evidence,guest_until FROM account_places
        WHERE channel=? AND lifetime=? AND identity=? AND address=?",
    )
    .bind(id)
    .bind(who.incarnation.0.as_slice())
    .bind(who.identity.as_slice())
    .bind(&who.address)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    if head.private {
        let prior: Admission = serde_json::from_slice(row.try_get("place")?)?;
        let proof: Evidence = serde_json::from_slice(row.try_get("evidence")?)?;
        let Some(basis) = Basis::invitation(
            &prior.room,
            who,
            &prior.issuer,
            &proof.ticket,
            &proof.accept,
        ) else {
            return Ok(None);
        };
        Ok(place(basis, prior.listener, row.try_get("guest_until")?))
    } else {
        let leaf: Leaf = serde_json::from_slice(row.try_get("place")?)?;
        let proof: PublicProof = serde_json::from_slice(row.try_get("evidence")?)?;
        let acceptance = hermod_proto::record::Digest::of(
            "certified public place",
            &[&serde_json::to_vec(&proof.membership)?],
        );
        Ok(place(
            Basis::Admission {
                place: leaf,
                head: proof.head.digest(),
                acceptance,
            },
            false,
            None,
        ))
    }
}

/// Recover only the originally signed facts of the *same* continuing
/// invitation. The caller also checks the audience in this transaction.
pub(super) async fn invitation(
    conn: &mut SqliteConnection,
    room: &str,
    scope: &hermod_proto::restart::invitation::Scope,
    current: &hermod_proto::restart::Place,
) -> anyhow::Result<Option<hermod_proto::restart::invitation::Invitation>> {
    let who = &current.account;
    let Some(row) = sqlx::query(
        "SELECT p.place,p.evidence FROM account_places p JOIN channels c ON c.id=p.channel
        WHERE c.name IS NULL AND c.room_id=? AND p.address=? AND p.lifetime=? AND p.identity=?",
    )
    .bind(room)
    .bind(&who.address)
    .bind(who.incarnation.0.as_slice())
    .bind(who.identity.as_slice())
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    let origin: Admission = serde_json::from_slice(row.try_get("place")?)?;
    let proof: Evidence = serde_json::from_slice(row.try_get("evidence")?)?;
    if !proof.valid(&origin, who)
        || origin.creation != scope.channel.creation
        || current.listener != origin.listener
    {
        return Ok(None);
    }
    let answer = hermod_proto::restart::invitation::Invitation {
        room: origin.room.clone(),
        note: hermod_proto::JoinNote {
            ticket: Some(proof.ticket),
            accept: Some(proof.accept),
        },
        keep: proof.kept.as_ref().and_then(|k| k.action.clone()),
    };
    Ok(answer
        .matches(
            scope,
            current,
            &origin.room,
            &origin.issuer,
            crate::history::now(),
            |_| proof.kept.is_some(),
        )
        .then_some(answer))
}

pub(super) async fn revoke(
    conn: &mut SqliteConnection,
    user: i64,
    room: Option<&str>,
) -> anyhow::Result<bool> {
    Ok(sqlx::query("DELETE FROM account_places WHERE (lifetime=(SELECT incarnation FROM account_lifetimes WHERE account=?1)
        OR EXISTS(SELECT 1 FROM remote_members m JOIN remote_device_lists d ON d.address=m.address
          WHERE -m.id=?1 AND d.address=account_places.address AND d.lifetime=account_places.lifetime
          AND d.identity=account_places.identity))
        AND (?2 IS NULL OR channel=(SELECT id FROM channels WHERE room_id=?2))")
        .bind(user).bind(room).execute(conn).await?.rows_affected()>0)
}
