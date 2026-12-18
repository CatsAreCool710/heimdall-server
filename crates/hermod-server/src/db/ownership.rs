//! Signed local handoffs and succession. Read every input from the
//! transaction which installs the decision. A member count, contact
//! entry or client-supplied account is never an admission proof.

use super::{
    Db,
    authority::{index, principal, verified},
    notices,
};
use hermod_proto::{
    binding::{Account, Channel, Id, Session},
    control::{
        Accepted, Assignment, Authority, Change, Consent, OwnerChange, Reply,
        settlement::{ChannelNotice, MemberNotice, MemberReason},
        succession::{ConditionalTransfer, Joint, Signature},
        transfer::Current,
    },
    keys::SignedDeviceList,
    moderation::ChannelState,
    record::{Digest, Signed},
    wire::{self, Mutation},
};
use sqlx::{Row, SqliteConnection};

pub(super) mod renewal;

struct Live {
    id: i64,
    head: Authority,
    state: ChannelState,
    assignment: Assignment,
    suspended: bool,
}

impl Live {
    async fn load(
        conn: &mut SqliteConnection,
        room: &str,
        host: &str,
        holding: Id,
    ) -> anyhow::Result<Option<Self>> {
        let Some(row) = sqlx::query(
            "SELECT c.id,c.name IS NULL AS private,c.state,c.suspended_at!=0 AS suspended,
            h.creation,h.origin,h.roster,h.policy,h.transition,x.revision,o.address,o.identity,o.incarnation
            FROM channels c JOIN authority_heads h ON h.channel=c.id
            JOIN channel_controls x ON x.channel=c.id JOIN channel_owners o ON o.channel=c.id
            WHERE c.room_id=? AND h.host=? AND h.status='verified'
            AND o.active AND o.holding=?",
        )
        .bind(room)
        .bind(host)
        .bind(holding.0.as_slice())
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(None);
        };
        let head = Authority {
            channel: Channel {
                host: host.into(),
                creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
                origin_hash: row.try_get::<&[u8], _>("origin")?.try_into()?,
            },
            private: row.try_get("private")?,
            revision: row.try_get::<i64, _>("revision")?.try_into()?,
            roster: Digest(row.try_get::<&[u8], _>("roster")?.try_into()?),
            policy: row
                .try_get::<Option<&[u8]>, _>("policy")?
                .map(|bytes| bytes.try_into().map(Digest))
                .transpose()?,
            transition: row
                .try_get::<Option<&[u8]>, _>("transition")?
                .map(|v| v.try_into().map(Digest))
                .transpose()?,
        };
        let state =
            super::succession::restore(conn, room, serde_json::from_str(row.try_get("state")?)?)
                .await?;
        if state.inheritance.as_ref().map(|p| p.digest()) != head.transition {
            return Ok(None);
        }
        let Some(owner) = principal(conn, row.try_get("address")?, host).await? else {
            return Ok(None);
        };
        if owner.identity != row.try_get::<&[u8], _>("identity")?
            || owner.incarnation.0 != row.try_get::<&[u8], _>("incarnation")?
            || !state
                .rosters
                .last()
                .is_some_and(|r| head.binds(r, state.policy.as_ref()))
        {
            return Ok(None);
        }
        Ok(Some(Self {
            id: row.try_get("id")?,
            head,
            state,
            assignment: Assignment { owner, holding },
            suspended: row.try_get("suspended")?,
        }))
    }

    async fn admits(
        &self,
        conn: &mut SqliteConnection,
        room: &str,
        who: &Account,
    ) -> anyhow::Result<bool> {
        if !who.at_home(&self.head.channel.host)
            || principal(conn, &who.address, &self.head.channel.host)
                .await?
                .as_ref()
                != Some(who)
            || self.state.policy.is_some()
                && !self
                    .state
                    .rules_for(room, None)
                    .is_some_and(|p| p.allows(&who.address))
        {
            return Ok(false);
        }
        super::places::eligible(conn, self.id, who).await
    }

    async fn joined(
        &self,
        conn: &mut SqliteConnection,
        room: &str,
        who: &Account,
    ) -> anyhow::Result<Option<super::groups::Joined>> {
        if !self.admits(conn, room, who).await? {
            return Ok(None);
        }
        super::groups::Joined::load(conn, room, &self.head.channel, who).await
    }

    async fn place(
        &self,
        conn: &mut SqliteConnection,
        who: &Account,
    ) -> anyhow::Result<Option<Digest>> {
        if !self.head.private {
            return Ok(None);
        }
        super::places::succession(conn, self.id, &self.head.channel, who)
            .await?
            .invitation(&self.head.channel, who)
    }

    async fn pending(
        &self,
        conn: &mut SqliteConnection,
        offer: Digest,
        candidate: &Account,
    ) -> anyhow::Result<Option<Signed<OwnerChange>>> {
        let value: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT grant_record FROM channel_designations
            WHERE channel=? AND holding=? AND offer=? AND candidate=? AND acceptance IS NULL",
        )
        .bind(self.id)
        .bind(self.assignment.holding.0.as_slice())
        .bind(offer.0.as_slice())
        .bind(candidate.incarnation.0.as_slice())
        .fetch_optional(conn)
        .await?;
        Ok(value.as_deref().map(serde_json::from_slice).transpose()?)
    }
}

/// Only the channel's signed chain determines the covered range.
/// A linked identity change also needs the home event's signing key.
async fn index_continuation(
    conn: &mut SqliteConnection,
    id: i64,
    revision: i64,
    room: &str,
    state: &ChannelState,
    signer: Option<&str>,
) -> anyhow::Result<()> {
    use anyhow::Context;
    let verified = state.admins(None).context("Invalid prior roster")?;
    let last = i64::try_from(verified.pin.index)?;
    let first = last - i64::try_from(state.rosters.len())? + 1;
    sqlx::query("INSERT INTO private_continuations(channel,revision,room,first_index,last_index,renewal_signer) VALUES(?,?,?,?,?,?)")
        .bind(id).bind(revision).bind(room).bind(first).bind(last).bind(signer).execute(conn).await?;
    Ok(())
}

/// All failures return without committing. Newly staged offers do not
/// displace an accepted successor until a verified acceptance arrives.
async fn apply(
    conn: &mut SqliteConnection,
    room: &str,
    host: &str,
    actor: &Account,
    action: &wire::Change,
    revision: u64,
) -> anyhow::Result<bool> {
    let signed = match action {
        wire::Change::Owner { request } | wire::Change::Conditional { request, .. } => request,
        wire::Change::TransferComplete { transfer } => &transfer.consent.reply,
        wire::Change::ContinueRoster { link } => &link.authority,
        _ => return Ok(false),
    };
    let Some(raw) = signed.open(&actor.identity) else {
        return Ok(false);
    };
    let Some(live) = Live::load(conn, room, host, raw.assignment.holding).await? else {
        return Ok(false);
    };
    let Some(request) = signed.decision(actor, &live.head, &live.assignment) else {
        return Ok(false);
    };
    if revision != live.head.revision
        || principal(conn, &actor.address, host).await?.as_ref() != Some(actor)
    {
        return Ok(false);
    }
    let holding = live.assignment.holding.0;
    // Both private signatures are mandatory, in their own action.
    // Public succession, handoff and withdrawals use the original
    // operation and cannot attach an unrelated signature.
    let conditional = live.head.private
        && matches!(
            &request.change,
            Change::SuccessorOffer { .. }
                | Change::SuccessorReply {
                    answer: Reply::Accept,
                    ..
                }
        );
    if conditional != matches!(action, wire::Change::Conditional { .. }) {
        return Ok(false);
    }
    let mut changed = false;
    match (&request.change, action) {
        (Change::LeaveWithOwners { .. }, wire::Change::Owner { .. }) if !live.suspended => {
            let mut survivors = Vec::new();
            let peers=sqlx::query("SELECT address,identity,incarnation,active FROM channel_owners WHERE channel=? AND holding!=? ORDER BY address")
                .bind(live.id).bind(holding.as_slice()).fetch_all(&mut *conn).await?;
            for peer in peers {
                let Some(person) = principal(conn, peer.try_get("address")?, host).await? else {
                    return Ok(false);
                };
                if !peer.try_get::<bool, _>("active")?
                    || person.identity != peer.try_get::<&[u8], _>("identity")?
                    || person.incarnation.0 != peer.try_get::<&[u8], _>("incarnation")?
                {
                    return Ok(false);
                }
                survivors.push(person);
            }
            let step = super::succession::Departure {
                assignment: live.assignment,
                survivors,
                request: signed.clone(),
            };
            let mut state = live.state;
            if step.apply(&mut state, room, &live.head).is_none() {
                return Ok(false);
            }
            let decision = signed.digest();
            sqlx::query(
                "INSERT INTO owner_departures(channel,revision,decision,proof) VALUES(?,?,?,?)",
            )
            .bind(live.id)
            .bind(i64::try_from(revision)?)
            .bind(decision.0.as_slice())
            .bind(serde_json::to_vec(&step)?)
            .execute(&mut *conn)
            .await?;
            sqlx::query("UPDATE channels SET state=? WHERE id=?")
                .bind(serde_json::to_string(&state)?)
                .bind(live.id)
                .execute(&mut *conn)
                .await?;
            sqlx::query("UPDATE authority_heads SET transition=? WHERE channel=?")
                .bind(decision.0.as_slice())
                .bind(live.id)
                .execute(&mut *conn)
                .await?;
            index(conn, room, host).await?;
            if !verified(conn, room).await? {
                return Ok(false);
            }
            changed = true;
        }
        (Change::ContinueRoster { .. }, wire::Change::ContinueRoster { link })
            if !live.suspended =>
        {
            let Some(next) = live
                .state
                .continued(room, &live.head, &live.assignment, link)
            else {
                return Ok(false);
            };
            let updated = sqlx::query("UPDATE conditional_roles SET continued_at=? WHERE channel=? AND continued_at IS NULL")
                .bind(i64::try_from(revision)?).bind(live.id).execute(&mut *conn).await?;
            let left=sqlx::query("UPDATE owner_departures SET continued_at=? WHERE channel=? AND continued_at IS NULL")
                .bind(i64::try_from(revision)?).bind(live.id).execute(&mut *conn).await?;
            if updated.rows_affected() == 0 && left.rows_affected() == 0 {
                return Ok(false);
            }
            sqlx::query("INSERT INTO ownership_changes(channel,revision,proof) VALUES(?,?,?)")
                .bind(live.id)
                .bind(i64::try_from(revision)?)
                .bind(serde_json::to_vec(&(&live.state, link))?)
                .execute(&mut *conn)
                .await?;
            if live.head.private {
                index_continuation(
                    conn,
                    live.id,
                    i64::try_from(revision)?,
                    room,
                    &live.state,
                    None,
                )
                .await?;
            }
            sqlx::query("UPDATE channels SET state=? WHERE id=?")
                .bind(serde_json::to_string(&next)?)
                .bind(live.id)
                .execute(&mut *conn)
                .await?;
            sqlx::query("UPDATE authority_heads SET transition=NULL,roster=? WHERE channel=?")
                .bind(link.next.roster.hash().as_slice())
                .bind(live.id)
                .execute(&mut *conn)
                .await?;
            index(conn, room, host).await?;
            if !verified(conn, room).await? {
                return Ok(false);
            }
            changed = true;
        }
        (
            Change::SuccessorOffer { candidate }
            | Change::HandoverOffer { candidate, .. }
            | Change::PromoteOwner { candidate, .. },
            wire::Change::Owner { .. } | wire::Change::Conditional { .. },
        ) => {
            let Some(joined) = live.joined(conn, room, candidate).await? else {
                return Ok(false);
            };
            if live.suspended {
                return Ok(false);
            }
            let transfer = match action {
                wire::Change::Conditional {
                    signature: Signature::Offer { signed: transfer },
                    ..
                } => {
                    let Some(place) = live.place(conn, candidate).await? else {
                        return Ok(false);
                    };
                    if !transfer.matches_offer(
                        signed,
                        &live.assignment,
                        &live.head,
                        joined.member(&live.head.channel)?,
                        place,
                    ) {
                        return Ok(false);
                    }
                    Some(serde_json::to_vec(transfer)?)
                }
                wire::Change::Owner { .. } => None,
                _ => return Ok(false),
            };
            sqlx::query("DELETE FROM channel_designations WHERE holding=? AND acceptance IS NULL")
                .bind(holding.as_slice())
                .execute(&mut *conn)
                .await?;
            sqlx::query(
                "INSERT INTO channel_designations(channel,holding,offer,candidate,grant_record,conditional_transfer)
                VALUES(?,?,?,?,?,?)",
            )
            .bind(live.id)
            .bind(holding.as_slice())
            .bind(signed.digest().0.as_slice())
            .bind(candidate.incarnation.0.as_slice())
            .bind(serde_json::to_vec(signed)?)
            .bind(transfer)
            .execute(&mut *conn)
            .await?;
        }
        (Change::SuccessorClear { offer }, wire::Change::Owner { .. }) => {
            if sqlx::query("DELETE FROM channel_designations WHERE holding=? AND offer=?")
                .bind(holding.as_slice())
                .bind(offer.0.as_slice())
                .execute(&mut *conn)
                .await?
                .rows_affected()
                != 1
            {
                return Ok(false);
            }
        }
        (
            Change::SuccessorReply { offer, answer }
            | Change::HandoverReply { offer, answer, .. }
            | Change::AcceptPromotion { offer, answer, .. },
            wire::Change::Owner { .. },
        ) if *answer != Reply::Accept => {
            let Some(row) = sqlx::query(
                "SELECT grant_record,acceptance IS NOT NULL AS accepted FROM channel_designations
                WHERE holding=? AND offer=? AND candidate=?",
            )
            .bind(holding.as_slice())
            .bind(offer.0.as_slice())
            .bind(actor.incarnation.0.as_slice())
            .fetch_optional(&mut *conn)
            .await?
            else {
                return Ok(false);
            };
            let original: Signed<OwnerChange> =
                serde_json::from_slice(row.try_get("grant_record")?)?;
            let Some(grant) = original.open(&live.assignment.owner.identity) else {
                return Ok(false);
            };
            if !matches!(
                (&request.change, grant.change),
                (Change::SuccessorReply { .. }, Change::SuccessorOffer { .. })
                    | (Change::HandoverReply { .. }, Change::HandoverOffer { .. })
                    | (Change::AcceptPromotion { .. }, Change::PromoteOwner { .. })
            ) || row.try_get::<bool, _>("accepted")? != (*answer == Reply::Withdraw)
            {
                return Ok(false);
            }
            sqlx::query("DELETE FROM channel_designations WHERE offer=?")
                .bind(offer.0.as_slice())
                .execute(&mut *conn)
                .await?;
        }
        (
            Change::SuccessorReply {
                offer,
                answer: Reply::Accept,
            },
            wire::Change::Owner { .. } | wire::Change::Conditional { .. },
        ) => {
            let Some(grant) = live.pending(conn, *offer, actor).await? else {
                return Ok(false);
            };
            let Some(offered) = grant.open(&live.assignment.owner.identity) else {
                return Ok(false);
            };
            let consent = Consent {
                offer: grant,
                reply: signed.clone(),
            };
            let Some(joined) = live.joined(conn, room, actor).await? else {
                return Ok(false);
            };
            let member = joined.member(&live.head.channel)?;
            if live.suspended
                || consent.check(
                    &live.assignment,
                    actor,
                    &offered.authority,
                    &live.head,
                    Some(member),
                ) != Some(Accepted::Successor)
            {
                return Ok(false);
            }
            let counter = match action {
                wire::Change::Conditional {
                    signature: Signature::Acceptance { signed: counter },
                    ..
                } => {
                    let Some(place) = live.place(conn, actor).await? else {
                        return Ok(false);
                    };
                    let Some(raw)=sqlx::query_scalar::<_,Option<Vec<u8>>>("SELECT conditional_transfer FROM channel_designations WHERE holding=? AND offer=? AND acceptance IS NULL")
                        .bind(holding.as_slice()).bind(offer.0.as_slice()).fetch_one(&mut *conn).await?
                    else{return Ok(false)};
                    let joint = Joint {
                        transfer: serde_json::from_slice(&raw)?,
                        acceptance: counter.clone(),
                    };
                    if !joint.matches(&consent, &live.assignment, &live.head, member, place) {
                        return Ok(false);
                    }
                    Some(serde_json::to_vec(counter)?)
                }
                wire::Change::Owner { .. } => None,
                _ => return Ok(false),
            };
            sqlx::query(
                "DELETE FROM channel_designations WHERE holding=? AND acceptance IS NOT NULL",
            )
            .bind(holding.as_slice())
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "UPDATE channel_designations SET acceptance=?,countersignature=? WHERE offer=?",
            )
            .bind(serde_json::to_vec(signed)?)
            .bind(counter)
            .bind(offer.0.as_slice())
            .execute(&mut *conn)
            .await?;
        }
        (
            Change::HandoverReply {
                offer,
                answer: Reply::Accept,
                ..
            }
            | Change::AcceptPromotion {
                offer,
                answer: Reply::Accept,
                ..
            },
            wire::Change::TransferComplete { transfer },
        ) => {
            let Some(joined) = live.joined(conn, room, actor).await? else {
                return Ok(false);
            };
            let member = joined.member(&live.head.channel)?;
            if live.suspended
                || live.pending(conn, *offer, actor).await?.as_ref()
                    != Some(&transfer.consent.offer)
            {
                return Ok(false);
            }
            let Some(offered) = transfer.consent.offer.open(&live.assignment.owner.identity) else {
                return Ok(false);
            };
            let Some(admins) = live.state.admins_at(None, host, live.head.private) else {
                return Ok(false);
            };
            let Some(roster) = live.state.rosters.last() else {
                return Ok(false);
            };
            let current = Current {
                authority: &live.head,
                room,
                roster,
                policy: live.state.policy.as_ref(),
                effective: &admins.roster.admins,
                assignment: &live.assignment,
            };
            if !transfer.valid(&current, &offered.authority, actor, Some(member)) {
                return Ok(false);
            }
            // A promotion retains the outgoing holding, so its pending
            // offer would otherwise survive the successful operation.
            sqlx::query("DELETE FROM channel_designations WHERE holding=? AND offer=? AND acceptance IS NULL")
                .bind(holding.as_slice()).bind(offer.0.as_slice()).execute(&mut *conn).await?;
            let mut state = live.state;
            if !state.extend(transfer.next.roster.clone()) {
                return Ok(false);
            }
            state.policy = transfer.next.rules.clone();
            sqlx::query("UPDATE channels SET state=? WHERE id=?")
                .bind(serde_json::to_string(&state)?)
                .bind(live.id)
                .execute(&mut *conn)
                .await?;
            index(conn, room, host).await?;
            if !verified(conn, room).await? {
                return Ok(false);
            }
            sqlx::query("INSERT INTO ownership_changes(channel,revision,proof) VALUES(?,?,?)")
                .bind(live.id)
                .bind(i64::try_from(revision)?)
                .bind(serde_json::to_vec(transfer)?)
                .execute(&mut *conn)
                .await?;
            changed = true;
        }
        _ => return Ok(false),
    }
    if changed {
        notices::record(conn, room, Some(MemberReason::Ownership)).await?;
    } else {
        sqlx::query("UPDATE channel_controls SET revision=revision+1 WHERE channel=?")
            .bind(live.id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(true)
}

/// A departure retires offers and accepted grants in the same write.
/// A later return under the same key must start from a new offer.
pub(super) async fn lapse(
    conn: &mut SqliteConnection,
    user: i64,
    room: Option<&str>,
) -> anyhow::Result<bool> {
    let revoked = super::places::revoke(conn, user, room).await?;
    let lapsed = end_offers(conn, Some(user), room).await?;
    Ok(revoked || lapsed)
}

/// A device leaving is not an account departure. Retain the signed
/// account place, but never resurrect a grant on a subsequent self-join.
pub(super) async fn lapse_unoccupied(
    conn: &mut SqliteConnection,
    room: &str,
) -> anyhow::Result<bool> {
    end_offers(conn, None, Some(room)).await
}

async fn end_offers(
    conn: &mut SqliteConnection,
    user: Option<i64>,
    room: Option<&str>,
) -> anyhow::Result<bool> {
    let grants = sqlx::query(
        "SELECT d.offer,d.grant_record,d.channel,o.identity,o.incarnation,o.address,h.creation,h.host,h.origin
        FROM channel_designations d JOIN account_lifetimes a ON a.incarnation=d.candidate
        JOIN channel_owners o ON o.holding=d.holding JOIN authority_heads h ON h.channel=d.channel
        JOIN channels c ON c.id=d.channel WHERE (?2 IS NULL OR c.room_id=?2)
        AND (a.account=?1 OR (?1 IS NULL AND NOT EXISTS(
          SELECT 1 FROM group_admissions g WHERE g.room=c.room_id
          AND g.lifetime=d.candidate AND g.join_proof IS NOT NULL)))",
    )
    .bind(user)
    .bind(room)
    .fetch_all(&mut *conn)
    .await?;
    for r in &grants {
        let offer = Digest(r.try_get::<&[u8], _>("offer")?.try_into()?);
        sqlx::query("DELETE FROM channel_designations WHERE offer=?")
            .bind(offer.0.as_slice())
            .execute(&mut *conn)
            .await?;
        let revision: i64 = sqlx::query_scalar(
            "UPDATE channel_controls SET revision=revision+1 WHERE channel=? RETURNING revision",
        )
        .bind(r.try_get::<i64, _>("channel")?)
        .fetch_one(&mut *conn)
        .await?;
        let channel = Channel {
            host: r.try_get("host")?,
            creation: Id(r.try_get::<&[u8], _>("creation")?.try_into()?),
            origin_hash: r.try_get::<&[u8], _>("origin")?.try_into()?,
        };
        let notice = MemberNotice {
            id: Id::fresh(),
            channel,
            revision: revision.try_into()?,
            change: {
                let grant: Signed<OwnerChange> =
                    serde_json::from_slice(r.try_get("grant_record")?)?;
                match grant.open(r.try_get("identity")?).map(|v| v.change) {
                    Some(Change::SuccessorOffer { .. }) => ChannelNotice::SuccessorLapsed { offer },
                    Some(Change::HandoverOffer { .. }) => ChannelNotice::HandoverLapsed { offer },
                    Some(Change::PromoteOwner { .. }) => ChannelNotice::PromotionLapsed { offer },
                    _ => anyhow::bail!("Invalid local offer"),
                }
            },
        };
        sqlx::query("INSERT INTO member_notices(notice,creation,revision,lifetime,identity,address,home,local,body)
            VALUES(?,?,?,?,?,?,?,1,?)").bind(notice.id.0.as_slice()).bind(notice.channel.creation.0.as_slice()).bind(revision)
            .bind(r.try_get::<&[u8],_>("incarnation")?).bind(r.try_get::<&[u8],_>("identity")?)
            .bind(r.try_get::<&str,_>("address")?).bind(&notice.channel.host).bind(serde_json::to_vec(&notice)?)
            .execute(&mut *conn).await?;
    }
    Ok(!grants.is_empty())
}

impl Db {
    /// Identity changes and account closure can lapse several grants
    /// without a channel edit. Keep each affected group in step.
    pub(super) async fn lapse_all(
        &self,
        conn: &mut SqliteConnection,
        user: i64,
    ) -> anyhow::Result<()> {
        let rooms = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT c.room_id FROM channel_designations d
             JOIN account_lifetimes a ON d.candidate=a.incarnation
             JOIN channels c ON d.channel=c.id WHERE a.account=?",
        )
        .bind(user)
        .fetch_all(&mut *conn)
        .await?;
        lapse(conn, user, None).await?;
        for room in rooms {
            super::groups::channels::access_changed(conn, &room, &self.permits).await?;
        }
        Ok(())
    }

    pub(crate) async fn offers(
        &self,
        user: i64,
    ) -> anyhow::Result<Vec<hermod_proto::ServerMessage>> {
        Ok(self
            .pending_offers(Some(user), None)
            .await?
            .into_iter()
            .map(|(_, m)| m)
            .collect())
    }

    /// Login selects one account. Live delivery selects only the exact
    /// grant that was just committed, never an address supplied on wire.
    async fn pending_offers(
        &self,
        user: Option<i64>,
        offer: Option<Digest>,
    ) -> anyhow::Result<Vec<(i64, hermod_proto::ServerMessage)>> {
        let rows = sqlx::query(
            "SELECT d.grant_record,o.identity,u.identity AS recipient,a.incarnation,a.account
            FROM channel_designations d JOIN channel_owners o ON d.holding=o.holding
            JOIN account_lifetimes a ON a.incarnation=d.candidate JOIN users u ON u.id=a.account
            WHERE (a.account=? OR d.offer=?) AND d.acceptance IS NULL AND o.active
            AND NOT u.disabled AND NOT u.pending AND u.identity IS NOT NULL
            ORDER BY d.rowid LIMIT 32",
        )
        .bind(user)
        .bind(offer.map(|o| o.0.to_vec()))
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::new();
        for row in rows {
            let change: Signed<OwnerChange> = serde_json::from_slice(row.try_get("grant_record")?)?;
            let Some(
                Change::SuccessorOffer { candidate }
                | Change::HandoverOffer { candidate, .. }
                | Change::PromoteOwner { candidate, .. },
            ) = change.open(row.try_get("identity")?).map(|g| g.change)
            else {
                continue;
            };
            let recipient: hermod_proto::IdentityInfo =
                serde_json::from_str(row.try_get("recipient")?)?;
            if recipient.identity_key == candidate.identity
                && candidate.incarnation.0 == row.try_get::<&[u8], _>("incarnation")?
            {
                out.push((
                    row.try_get("account")?,
                    hermod_proto::ServerMessage::AccountControl {
                        answer: Box::new(wire::AccountResult::Offer { change }),
                    },
                ));
            }
        }
        Ok(out)
    }

    /// Called only after the matching success receipt. Duplicate delivery
    /// is harmless. A withdrawn, lapsed or replaced offer is no longer live.
    pub(crate) async fn new_offer(
        &self,
        mutation: &Mutation,
    ) -> anyhow::Result<Vec<(i64, hermod_proto::ServerMessage)>> {
        match serde_json::from_slice::<wire::Change>(&mutation.body)? {
            wire::Change::Owner { request } | wire::Change::Conditional { request, .. } => {
                self.pending_offers(None, Some(request.digest())).await
            }
            _ => Ok(Vec::new()),
        }
    }

    pub(crate) async fn local_principal(
        &self,
        address: &str,
        host: &str,
    ) -> anyhow::Result<Option<Account>> {
        principal(&mut *self.pool.acquire().await?, address, host).await
    }

    /// The request and binding are both local even for a federated
    /// channel. An exact retry cannot fall through to a reused room.
    pub(crate) async fn end_by_owner(
        &self,
        state: &crate::AppState,
        user: i64,
        session: &Session,
        room: &str,
        signed: &Signed<OwnerChange>,
    ) -> anyhow::Result<bool> {
        let ch = &session.binding().challenge;
        let host = &state.config.domain;
        if ch.room != room || ch.hub != *host || ch.home != *host {
            return Ok(false);
        }
        let mut tx = self.begin_write().await?;
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(false);
        }
        let Some(s) = signed.open(&ch.account.identity) else {
            return Ok(false);
        };
        if s.actor != ch.account
            || s.assignment.owner != ch.account
            || s.authority.channel.host != *host
            || !matches!(
                s.change,
                Change::DeleteChannel {
                    confirmed: true,
                    ..
                }
            )
        {
            return Ok(false);
        }
        let operation = Digest::of(
            "local Owner operation",
            &[&ch.account.incarnation.0, &s.operation.0],
        );
        let digest = signed.digest();
        let issued = crate::history::now();
        if let Some(stored) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT decision FROM owner_end_receipts WHERE operation=? AND expires>?",
        )
        .bind(operation.0.as_slice())
        .bind(issued)
        .fetch_optional(&mut *tx)
        .await?
        {
            return Ok(stored == digest.0);
        }
        let Some(live) = Live::load(&mut tx, room, host, s.assignment.holding).await? else {
            return Ok(false);
        };
        let checked = match &s.change {
            Change::DeleteChannel {
                scope: hermod_proto::control::leave::Deletion::Last { observed },
                ..
            } => {
                let Some(fresh) =
                    super::groups::leaving::check_last(&mut tx, session, observed, issued).await?
                else {
                    return Ok(false);
                };
                Some(fresh)
            }
            Change::DeleteChannel {
                scope: hermod_proto::control::leave::Deletion::Everyone,
                ..
            } => None,
            _ => return Ok(false),
        };
        if !live
            .state
            .can_end_channel(room, &live.head, &live.assignment, signed, checked.as_ref())
            || !verified(&mut tx, room).await?
        {
            return Ok(false);
        }
        let before =
            sqlx::query_scalar::<_, i64>("SELECT COALESCE(MAX(sequence),0) FROM member_notices")
                .fetch_one(&mut *tx)
                .await?;
        self.permits.pause(room);
        let Some(gone) = Self::close_in(&mut tx, room).await? else {
            return Ok(false);
        };
        sqlx::query("INSERT INTO owner_end_receipts(operation,decision,expires) VALUES(?,?,?)")
            .bind(operation.0.as_slice())
            .bind(digest.0.as_slice())
            .bind(issued + 30 * 86400)
            .execute(&mut *tx)
            .await?;
        let messages = notices::ready(&mut tx, before).await?;
        tx.commit().await?;
        for old in gone {
            state.rooms.lock().closed(&old)
        }
        notices::deliver(state, messages);
        Ok(true)
    }

    pub(crate) async fn owner_submit(
        &self,
        user: i64,
        session: &Session,
        mutation: &Mutation,
    ) -> anyhow::Result<Option<wire::Event>> {
        let mut tx = self.begin_write().await?;
        let b = session.binding();
        let actor = &b.challenge.account;
        let a = &mutation.attempt;
        let room = &a.group.room;
        let Some(list) = directory(&mut tx, user, session).await? else {
            return Ok(None);
        };
        let Some(action) = mutation.verified(session, &list, crate::history::now()) else {
            return Ok(None);
        };
        if let wire::Change::CaseRoute { channel, case } = &action {
            let result =
                super::groups::cases::issue(&mut tx, session, mutation, channel, *case).await?;
            tx.commit().await?;
            return Ok(result);
        }
        if let wire::Change::Grant { grant } = &action {
            let result = super::groups::grant(&mut tx, session, a, grant).await?;
            tx.commit().await?;
            return Ok(result);
        }
        if user <= 0 || b.challenge.home != b.challenge.hub {
            return Ok(None);
        }
        let Some(at)=sqlx::query("SELECT g.epoch,g.revision,h.mls_group FROM room_generations g JOIN public_heads h
            ON g.room=h.room AND g.generation=h.generation WHERE g.room=? AND g.generation=? AND g.phase='active'")
            .bind(room).bind(i64::try_from(a.group.generation)?).fetch_optional(&mut *tx).await? else{return Ok(None)};
        if at.try_get::<&[u8], _>("mls_group")? != a.group.group {
            return Ok(None);
        }
        let identity = serde_json::to_vec(actor)?;
        let digest = mutation.digest();
        if let Some(existing)=sqlx::query("SELECT actor,digest,result,at FROM group_attempts WHERE room=? AND generation=? AND attempt=?")
            .bind(room).bind(i64::try_from(a.group.generation)?).bind(a.attempt.0.as_slice()).fetch_optional(&mut *tx).await?{
            if existing.try_get::<i64,_>("at")? <= super::groups::replay::cutoff(crate::history::now())
                || existing.try_get::<&[u8],_>("actor")?!=identity || existing.try_get::<&[u8],_>("digest")?!=digest.0{return Ok(None)}
            return Ok(Some(serde_json::from_slice(existing.try_get("result")?)?))
        }
        if u64::try_from(at.try_get::<i64, _>("epoch")?)? != a.base
            || u64::try_from(at.try_get::<i64, _>("revision")?)? != a.revision
            || !apply(
                &mut tx,
                room,
                &b.challenge.hub,
                actor,
                &action,
                a.control_revision,
            )
            .await?
        {
            return Ok(None);
        }
        if matches!(
            action,
            wire::Change::ContinueRoster { .. } | wire::Change::TransferComplete { .. }
        ) {
            super::groups::channels::changed(&mut tx, room, &self.permits).await?;
        } else {
            super::groups::channels::access_changed(&mut tx, room, &self.permits).await?;
        }
        let result = wire::Event::Received { request: digest };
        sqlx::query("INSERT INTO group_attempts(room,generation,attempt,actor,digest,result,at) VALUES(?,?,?,?,?,?,?)")
            .bind(room).bind(i64::try_from(a.group.generation)?).bind(a.attempt.0.as_slice())
            .bind(identity).bind(digest.0.as_slice()).bind(serde_json::to_vec(&result)?).bind(crate::history::now()).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Some(result))
    }
}

/// The caller has rechecked the device list inside this transaction.
/// Candidates can see only their own exact offer, including after a
/// revision change. They cannot enumerate the Owner's other choices.
async fn view(
    conn: &mut SqliteConnection,
    room: &str,
    host: &str,
    actor: &Account,
    candidate: Option<&str>,
    offer: Option<Digest>,
) -> anyhow::Result<Option<wire::OwnershipView>> {
    if !actor.at_home(host)
        || (candidate.is_some() && offer.is_some())
        || principal(conn, &actor.address, host).await?.as_ref() != Some(actor)
    {
        return Ok(None);
    }
    let Some(holding) = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT o.holding FROM channel_owners o
        JOIN channels c ON o.channel=c.id WHERE c.room_id=?1 AND o.active AND
        ((?2 IS NULL AND o.incarnation=?3) OR EXISTS (SELECT 1 FROM channel_designations d
          WHERE d.holding=o.holding AND d.offer=?2 AND d.candidate=?3))",
    )
    .bind(room)
    .bind(offer.map(|d| d.0.to_vec()))
    .bind(actor.incarnation.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let Some(live) = Live::load(conn, room, host, Id(holding.as_slice().try_into()?)).await? else {
        return Ok(None);
    };
    if offer.is_none() && live.assignment.owner != *actor {
        return Ok(None);
    }
    let candidate = match candidate {
        Some(addr) => {
            let Some(account) = principal(conn, addr, host).await? else {
                return Ok(None);
            };
            Some(account)
        }
        None => None,
    };
    let mut pending = None;
    let mut successor = None;
    let mut conditional: Option<Signed<ConditionalTransfer>> = None;
    let place = match candidate.as_ref().or_else(|| offer.map(|_| actor)) {
        Some(who) if live.joined(conn, room, who).await?.is_some() => live.place(conn, who).await?,
        Some(_) => return Ok(None),
        _ => None,
    };
    for r in sqlx::query("SELECT grant_record,acceptance,conditional_transfer FROM channel_designations WHERE holding=? AND (?2 IS NULL OR offer=?2)")
        .bind(holding).bind(offer.map(|d|d.0.to_vec())).fetch_all(conn).await? {
        let grant:Signed<OwnerChange>=serde_json::from_slice(r.try_get("grant_record")?)?;
        if let Some(reply)=r.try_get::<Option<&[u8]>,_>("acceptance")? {
            successor=Some(Consent{offer:grant,reply:serde_json::from_slice(reply)?});
        }else{
            conditional=r.try_get::<Option<&[u8]>,_>("conditional_transfer")?.map(serde_json::from_slice).transpose()?;
            pending=Some(grant)
        }
    }
    Ok(Some(wire::OwnershipView {
        head: live.head,
        assignment: live.assignment,
        candidate,
        place,
        conditional,
        pending,
        successor,
    }))
}

pub(super) async fn directory(
    conn: &mut SqliteConnection,
    user: i64,
    session: &Session,
) -> anyhow::Result<Option<SignedDeviceList>> {
    let b = session.binding();
    let ch = &b.challenge;
    if user < 0 {
        return super::groups::lists::remote_directory(conn, user, session).await;
    }
    if ch.home != ch.hub
        || ch.expires <= crate::history::now()
        || principal(conn, &ch.account.address, &ch.home)
            .await?
            .as_ref()
            != Some(&ch.account)
    {
        return Ok(None);
    }
    let Some(json)=sqlx::query_scalar::<_,String>("SELECT u.device_list FROM users u
        JOIN account_lifetimes a ON a.account=u.id WHERE u.id=? AND a.incarnation=? AND NOT u.disabled
        AND u.device_list IS NOT NULL AND NOT a.fenced").bind(user).bind(b.challenge.account.incarnation.0.as_slice())
        .fetch_optional(conn).await? else{return Ok(None)};
    let list: SignedDeviceList = serde_json::from_str(&json)?;
    Ok(b.current(&list).then_some(list))
}

impl Db {
    pub(crate) async fn owner_view(
        &self,
        user: i64,
        session: &Session,
        candidate: Option<&str>,
        offer: Option<Digest>,
    ) -> anyhow::Result<Option<wire::Event>> {
        let mut tx = self.pool.begin().await?;
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(None);
        }
        let ch = &session.binding().challenge;
        Ok(
            view(&mut tx, &ch.room, &ch.hub, &ch.account, candidate, offer)
                .await?
                .map(|v| wire::Event::Ownership { view: Box::new(v) }),
        )
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use hermod_e2ee::AccountSecret;
    use hermod_proto::{
        JoinTicket, Reach, TicketTerms,
        control::transfer::{Carried, TransferComplete},
        moderation::{Admin, Level, NextRoster},
        wire::Change as Action,
    };

    const HOST: &str = "example.org";
    fn room() -> &'static str {
        static ID: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| hermod_e2ee::RoomKey::from_bytes([11; 32]).id());
        &ID
    }

    async fn local(db: &Db, name: &str) -> anyhow::Result<(i64, AccountSecret, Account)> {
        let user = db.create_user(name, "a password").await?.id;
        let key = AccountSecret::generate();
        db.set_identity(user, &key.identity_info()).await?;
        let person = db
            .local_principal(&format!("{name}@{HOST}"), HOST)
            .await?
            .unwrap();
        Ok((user, key, person))
    }
    fn admin(a: &Account) -> Admin {
        Admin {
            address: a.address.clone(),
            level: Level::Owner,
            key: a.identity.to_vec(),
        }
    }
    struct Pair {
        room: String,
        db: Db,
        kim: i64,
        sam: i64,
        owner: AccountSecret,
        incoming: AccountSecret,
        candidate: Account,
        holding: Id,
    }
    pub(in crate::db) async fn restart_member(
        db: Db,
        id: String,
        owner: (i64, AccountSecret),
        member: (i64, AccountSecret, Account),
        designate: bool,
    ) -> anyhow::Result<()> {
        let pair = Pair::pair(db, id, owner, member).await?;
        if designate {
            pair.accept_designation().await?;
        } else {
            pair.join().await?;
        }
        let mut tx = pair.db.begin_write().await?;
        crate::db::groups::channels::access_changed(&mut tx, &pair.room, &pair.db.permits).await?;
        tx.commit().await?;
        Ok(())
    }
    pub(in crate::db) async fn continue_after_closure(
        db: &Db,
        room: &str,
        candidate: &Account,
        incoming: &AccountSecret,
    ) -> anyhow::Result<ChannelState> {
        use hermod_proto::control::{rules_hash, transfer::ContinueRoster};
        let state = db.channel_by_room(room).await?.unwrap().1.unwrap();
        assert!(state.inheritance.is_some());
        let admins = state.admins(None).unwrap();
        let next = admins.next().unwrap().roster(admins.roster.admins);
        let roster = incoming.sign_roster(&next);
        let mut rules = state.rules_for(room, None).unwrap();
        rules.roster = next.index;
        let policy = incoming.sign_policy(&rules);
        let mut tx = db.begin_write().await?;
        let view = view(&mut tx, room, HOST, candidate, None, None)
            .await?
            .unwrap();
        let authority = incoming
            .sign_owner_change(&OwnerChange {
                authority: view.head.clone(),
                actor: candidate.clone(),
                assignment: view.assignment,
                operation: Id::fresh(),
                change: Change::ContinueRoster {
                    next_roster: Digest(roster.hash()),
                    carried_rules: Some(rules_hash(&policy)),
                },
            })
            .unwrap();
        let link = Action::ContinueRoster {
            link: Box::new(ContinueRoster {
                authority,
                next: Carried {
                    roster,
                    rules: Some(policy),
                },
            }),
        };
        assert!(apply(&mut tx, room, HOST, candidate, &link, view.head.revision).await?);
        crate::db::groups::channels::access_changed(&mut tx, room, &db.permits).await?;
        tx.commit().await?;
        Ok(db.channel_by_room(room).await?.unwrap().1.unwrap())
    }
    impl Pair {
        async fn setup() -> anyhow::Result<Self> {
            Self::in_db(Db::open_in_memory().await?).await
        }
        async fn in_db(db: Db) -> anyhow::Result<Self> {
            let id = room().to_owned();
            let (kim, owner, account) = local(&db, "Kim").await?;
            let (sam, incoming, candidate) = local(&db, "Sam").await?;
            let roster = NextRoster::first(&id).roster(vec![admin(&account)]);
            let state = ChannelState::start(&id, owner.sign_roster(&roster)).unwrap();
            let maker = super::super::Maker {
                user_id: kim,
                private_per_account: 0,
                staff: false,
            };
            assert_eq!(
                db.create_private_channel(
                    HOST,
                    &hermod_e2ee::RoomKey::from_bytes([11; 32]).auth_key(),
                    &state,
                    maker,
                    Reach::Federated
                )
                .await?,
                Ok(true)
            );
            Self::pair(db, id, (kim, owner), (sam, incoming, candidate)).await
        }
        async fn pair(
            db: Db,
            id: String,
            (kim, owner): (i64, AccountSecret),
            (sam, incoming, candidate): (i64, AccountSecret, Account),
        ) -> anyhow::Result<Self> {
            let holding = Id(sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT holding FROM channel_owners",
            )
            .fetch_one(&db.pool)
            .await?
            .as_slice()
            .try_into()?);
            Ok(Self {
                room: id,
                db,
                kim,
                sam,
                owner,
                incoming,
                candidate,
                holding,
            })
        }
        async fn live(&self) -> anyhow::Result<Live> {
            Ok(Live::load(
                &mut *self.db.pool.acquire().await?,
                &self.room,
                HOST,
                self.holding,
            )
            .await?
            .unwrap())
        }
        async fn join(&self) -> anyhow::Result<()> {
            let ticket = JoinTicket::random();
            let accepted = self.incoming.sign_join_accept(
                &self.room,
                &self.candidate.address,
                &ticket,
                0,
                false,
                100,
            );
            let grant = self.owner.sign_ticket(
                &self.room,
                "kim@example.org",
                (&ticket.hash(), &ticket.key()),
                &TicketTerms::default(),
                90,
            );
            self.db
                .join_with_ticket(&self.room, self.sam, &accepted, &grant, None, false)
                .await
        }
        async fn sign(
            &self,
            change: Change,
            by_owner: bool,
        ) -> anyhow::Result<Signed<OwnerChange>> {
            let live = self.live().await?;
            let (signer, actor) = if by_owner {
                (&self.owner, live.assignment.owner.clone())
            } else {
                (&self.incoming, self.candidate.clone())
            };
            Ok(signer
                .sign_owner_change(&OwnerChange {
                    actor,
                    operation: Id::fresh(),
                    authority: live.head,
                    assignment: live.assignment,
                    change,
                })
                .unwrap())
        }
        async fn run(&self, action: &Action, by_owner: bool) -> anyhow::Result<bool> {
            let live = self.live().await?;
            let actor = if by_owner {
                &live.assignment.owner
            } else {
                &self.candidate
            };
            let mut tx = self.db.begin_write().await?;
            let accepted =
                apply(&mut tx, &self.room, HOST, actor, action, live.head.revision).await?;
            if accepted {
                crate::db::groups::channels::access_changed(&mut tx, &self.room, &self.db.permits)
                    .await?;
                tx.commit().await?
            }
            Ok(accepted)
        }
    }

    #[tokio::test]
    async fn a_private_owner_cannot_promote_a_second_owner() -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        pair.join().await?;
        let live = pair.live().await?;
        let next = live
            .state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![admin(&live.assignment.owner), admin(&pair.candidate)]);
        let roster = pair.owner.sign_roster(&next);
        let promote = || Change::PromoteOwner {
            candidate: pair.candidate.clone(),
            next_roster: roster.clone(),
        };
        let request = pair.sign(promote(), true).await?;
        assert!(!pair.run(&Action::Owner { request }, true).await?);
        assert!(pair.db.offers(pair.sam).await?.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn public_confirmation_cannot_reinstate_a_lapsed_place() -> anyhow::Result<()> {
        use super::super::places;
        let (db, _, _, session) = super::super::groups::tests::public_candidate().await?;
        let who = &session.binding().challenge.account;
        let room = &session.binding().challenge.room;
        let sam = db.find_user("Sam").await?.unwrap().id;
        let id = sqlx::query_scalar("SELECT id FROM channels WHERE room_id=?")
            .bind(room)
            .fetch_one(&db.pool)
            .await?;
        let mut later = who.clone();
        later.incarnation = Id::fresh();
        assert!(db.acknowledge_place(sam, &session).await?.is_some());
        let mut conn = db.pool.acquire().await?;
        assert!(places::eligible(&mut conn, id, who).await?);
        assert!(!places::eligible(&mut conn, id, &later).await?);
        let mut channel = super::super::groups::tests::public_channel_head(&mut conn, room).await?;
        let proof = places::succession(&mut conn, id, &channel, who).await?;
        assert!(proof.valid(&channel, false, who)?);
        assert!(!proof.valid(&channel, true, who)?);
        assert!(!proof.valid(&channel, false, &later)?);
        channel.creation = Id::fresh();
        assert!(!proof.valid(&channel, false, who)?);
        assert!(places::revoke(&mut conn, sam, Some(room)).await?);
        drop(conn);
        assert!(db.acknowledge_place(sam, &session).await?.is_some());
        assert!(!places::eligible(&mut *db.pool.acquire().await?, id, who).await?);
        Ok(())
    }

    async fn accepted_promotion() -> anyhow::Result<Pair> {
        let (db, owner, incoming, session) =
            super::super::groups::tests::public_candidate().await?;
        let who = session.binding().challenge.clone();
        let kim = db.find_user("Kim").await?.unwrap().id;
        let sam = db.find_user("Sam").await?.unwrap().id;
        let pair = Pair::pair(db, who.room, (kim, owner), (sam, incoming, who.account)).await?;
        pair.db.note_member(&pair.room, pair.sam).await?;
        let live = pair.live().await?;
        let next = live
            .state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![admin(&live.assignment.owner), admin(&pair.candidate)]);
        let roster = pair.owner.sign_roster(&next);
        let promote = || Change::PromoteOwner {
            candidate: pair.candidate.clone(),
            next_roster: roster.clone(),
        };
        // Neither a capacity row nor an unconfirmed leaf confers a place.
        let early = pair.sign(promote(), true).await?;
        assert!(!pair.run(&Action::Owner { request: early }, true).await?);
        assert!(
            pair.db
                .acknowledge_place(pair.sam, &session)
                .await?
                .is_some()
        );
        assert!(pair.db.join_of(&pair.room, pair.sam).await?.is_none());
        let offer = pair.sign(promote(), true).await?;
        assert!(
            pair.run(
                &Action::Owner {
                    request: offer.clone()
                },
                true
            )
            .await?
        );
        assert_eq!(pair.db.offers(pair.sam).await?.len(), 1);
        for digest in [Digest([0; 32]), offer.digest()] {
            let reply = pair
                .sign(
                    Change::AcceptPromotion {
                        offer: digest,
                        answer: Reply::Accept,
                        carried_rules: None,
                    },
                    false,
                )
                .await?;
            let action = Action::TransferComplete {
                transfer: Box::new(TransferComplete {
                    consent: Consent {
                        offer: offer.clone(),
                        reply,
                    },
                    next: Carried {
                        roster: roster.clone(),
                        rules: None,
                    },
                }),
            };
            assert_eq!(pair.run(&action, false).await?, digest == offer.digest());
            assert!(!pair.run(&action, false).await?);
        }
        assert!(pair.db.offers(pair.sam).await?.is_empty());
        let grown = pair.live().await?;
        assert_eq!(grown.assignment, live.assignment);
        assert_eq!(grown.state.admins(None).unwrap().roster, next);
        Ok(pair)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_public_owner_can_leave_only_the_actual_coowners_and_replay_retains_their_roles()
    -> anyhow::Result<()> {
        let pair = accepted_promotion().await?;
        let live = pair.live().await?;
        let end = pair
            .sign(
                Change::DeleteChannel {
                    confirmed: true,
                    scope: hermod_proto::control::leave::Deletion::Everyone,
                },
                true,
            )
            .await?;
        assert!(
            !live
                .state
                .can_end_channel(&pair.room, &live.head, &live.assignment, &end, None)
        );
        let mut later = pair.candidate.clone();
        later.incarnation = Id::fresh();
        for (remaining, valid) in [(vec![later], false), (vec![pair.candidate.clone()], true)] {
            let request = pair
                .sign(Change::LeaveWithOwners { remaining }, true)
                .await?;
            assert_eq!(pair.run(&Action::Owner { request }, true).await?, valid);
        }
        assert!(pair.db.find_user("Kim").await?.is_some());
        pair.db.reconcile_authority(HOST).await?;
        let current = pair
            .db
            .channel_by_room(&pair.room)
            .await?
            .unwrap()
            .1
            .unwrap();
        assert_eq!(current.rosters, live.state.rosters);
        assert_eq!(
            current.admins(None).unwrap().roster.admins,
            [admin(&pair.candidate)]
        );
        pair.db.begin_settlement(pair.kim, HOST).await?;
        assert!(pair.db.begin_settlement(pair.sam, HOST).await.is_err());
        pair.db.erase_settled(pair.kim, &config()).await?;
        pair.db.reconcile_authority(HOST).await?;
        assert_eq!(
            pair.db
                .channel_by_room(&pair.room)
                .await?
                .unwrap()
                .1
                .unwrap()
                .admins(None)
                .unwrap()
                .roster
                .admins,
            [admin(&pair.candidate)]
        );
        sqlx::query("DELETE FROM owner_departures")
            .execute(&pair.db.pool)
            .await?;
        assert!(pair.db.channel_by_room(&pair.room).await.is_err());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_public_promotion_keeps_the_owner_and_requires_fresh_signed_consent()
    -> anyhow::Result<()> {
        let pair = accepted_promotion().await?;
        let now = crate::history::now();
        pair.db
            .suspend(
                crate::db::RestrictionBy::fixture(),
                "Kim",
                now + 3600,
                "review",
            )
            .await?;
        pair.db
            .suspend(
                crate::db::RestrictionBy::fixture(),
                "Sam",
                now + 3600,
                "review",
            )
            .await?;
        pair.db
            .unsuspend(crate::db::RestrictionBy::fixture(), "Sam", now)
            .await?;
        assert!(pair.db.channel_suspended(&pair.room).await?);
        pair.db
            .unsuspend(crate::db::RestrictionBy::fixture(), "Kim", now)
            .await?;
        assert!(!pair.db.channel_suspended(&pair.room).await?);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM channel_owners WHERE active")
                .fetch_one(&pair.db.pool)
                .await?,
            2
        );
        pair.db.operator_closure(pair.kim, &config()).await?;
        let kept = pair
            .db
            .channel_by_room(&pair.room)
            .await?
            .unwrap()
            .1
            .unwrap();
        assert_eq!(
            kept.admins(None).unwrap().roster.admins,
            [admin(&pair.candidate)]
        );
        assert_eq!(
            pair.db.server_channels(|_| 0).await?[0].owners,
            [pair.candidate.address]
        );
        Ok(())
    }

    #[tokio::test]
    async fn suspension_follows_each_owner_and_a_staff_exception_lasts_one_event()
    -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        let db = &pair.db;
        let now = crate::history::now();
        let until = now + 3600;
        let count = || {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM channel_holds").fetch_one(&db.pool)
        };
        assert!(
            db.suspend(crate::db::RestrictionBy::fixture(), "Kim", until, "review")
                .await?
        );
        assert!(db.channel_suspended(room()).await?);
        assert_eq!(count().await?, 1);
        let first: Vec<u8> = sqlx::query_scalar("SELECT source FROM channel_holds")
            .fetch_one(&db.pool)
            .await?;
        // An authorized lift on the channel does not lift the account.
        sqlx::query("DELETE FROM channel_holds WHERE source=?")
            .bind(&first)
            .execute(&db.pool)
            .await?;
        db.reconcile_authority(HOST).await?;
        assert!(!db.channel_suspended(room()).await?);
        assert!(
            db.find_user("Kim")
                .await?
                .unwrap()
                .suspension(now)
                .is_some()
        );
        assert!(
            db.suspend(
                crate::db::RestrictionBy::fixture(),
                "Kim",
                until + 60,
                "review"
            )
            .await?
        );
        let second: Vec<u8> = sqlx::query_scalar("SELECT source FROM channel_holds")
            .fetch_one(&db.pool)
            .await?;
        assert_ne!(first, second);
        assert!(
            db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", true)
                .await?
        );
        assert_eq!(count().await?, 2);
        sqlx::query(
            "INSERT INTO channel_holds(channel,started) SELECT id,unixepoch() FROM channels",
        )
        .execute(&db.pool)
        .await?;
        assert_eq!(count().await?, 3);
        db.expire_freezes(until).await?;
        assert_eq!(count().await?, 3);
        db.expire_freezes(until + 60).await?;
        assert_eq!(count().await?, 2);
        assert!(db.channel_suspended(room()).await?);
        assert!(
            db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", false)
                .await?
        );
        assert_eq!(count().await?, 1);
        assert!(db.channel_suspended(room()).await?);
        sqlx::query("DELETE FROM channel_holds WHERE source IS NULL")
            .execute(&db.pool)
            .await?;
        assert!(!db.channel_suspended(room()).await?);
        assert_eq!(pair.live().await?.assignment.holding, pair.holding);
        assert!(db.next_notice(pair.kim, None).await?.is_some());
        assert!(db.next_notice(pair.sam, None).await?.is_none());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn private_transfer_requires_membership_locality_and_explicit_consent()
    -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        let live = pair.live().await?;
        let next = live
            .state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![admin(&pair.candidate)]);
        let next = Carried {
            roster: pair.owner.sign_roster(&next),
            rules: None,
        };
        let handoff = |candidate: Account| Change::HandoverOffer {
            candidate,
            next_roster: next.roster.clone(),
        };
        let offer = pair.sign(handoff(pair.candidate.clone()), true).await?;
        let ask = Action::Owner {
            request: offer.clone(),
        };
        assert!(!pair.run(&ask, true).await?);
        pair.db.note_member(room(), pair.sam).await?;
        assert!(!pair.run(&ask, true).await?);
        pair.join().await?;
        // An accepted invitation without a device still cannot receive a handoff.
        assert!(!pair.run(&ask, true).await?);
        pair.occupy().await?;
        let foreign = Account {
            address: "sam@hermod.test".into(),
            ..pair.candidate.clone()
        };
        let invalid = Action::Owner {
            request: pair.sign(handoff(foreign), true).await?,
        };
        assert!(!pair.run(&invalid, true).await?);
        assert!(pair.run(&ask, true).await?);
        assert!(!pair.run(&ask, true).await?);
        assert_eq!(pair.db.offers(pair.sam).await?.len(), 1);
        assert!(pair.db.offers(pair.kim).await?.is_empty());
        {
            let mut conn = pair.db.pool.acquire().await?;
            assert!(
                view(&mut conn, room(), HOST, &pair.candidate, None, None)
                    .await?
                    .is_none()
            );
            assert!(
                view(
                    &mut conn,
                    room(),
                    HOST,
                    &pair.candidate,
                    Some("kim@example.org"),
                    Some(offer.digest())
                )
                .await?
                .is_none()
            );
            let private = view(
                &mut conn,
                room(),
                HOST,
                &pair.candidate,
                None,
                Some(offer.digest()),
            )
            .await?
            .unwrap();
            assert_eq!(private.pending, Some(offer.clone()));
            assert!(private.successor.is_none());
            let owner = view(
                &mut conn,
                room(),
                HOST,
                &live.assignment.owner,
                Some("sam@example.org"),
                None,
            )
            .await?
            .unwrap();
            assert_eq!(owner.candidate, Some(pair.candidate.clone()));
        }
        assert!(pair.db.begin_settlement(pair.kim, HOST).await.is_err());
        for answer in [Reply::Decline, Reply::Accept] {
            let reply = pair
                .sign(
                    Change::HandoverReply {
                        offer: offer.digest(),
                        answer,
                        carried_rules: None,
                    },
                    false,
                )
                .await?;
            let action = Action::TransferComplete {
                transfer: Box::new(TransferComplete {
                    consent: Consent {
                        offer: offer.clone(),
                        reply,
                    },
                    next: next.clone(),
                }),
            };
            assert_eq!(pair.run(&action, false).await?, answer == Reply::Accept);
        }
        assert!(pair.db.begin_settlement(pair.sam, HOST).await.is_err());
        pair.db.begin_settlement(pair.kim, HOST).await?;
        let state = pair.db.channel_by_room(room()).await?.unwrap().1.unwrap();
        assert_eq!(
            state.admins(None).unwrap().roster.admins,
            [admin(&pair.candidate)]
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verified_membership_follows_the_channel_across_a_move() -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        pair.join().await?;
        let live = pair.live().await?;
        let new_room = hermod_e2ee::RoomKey::random().id();
        let source = crate::db::groups::tests::Moving::start(
            &pair.db,
            &hermod_e2ee::RoomKey::from_bytes([11; 32]),
            &pair.owner,
        )
        .await?;
        assert_eq!(source.to(&new_room, None, false).await, Ok(false));
        pair.db.sweep_moved_rooms(crate::history::now() + 1).await?;
        {
            let mut conn = pair.db.pool.acquire().await?;
            let moved = Live::load(&mut conn, &new_room, HOST, pair.holding)
                .await?
                .unwrap();
            assert_eq!(moved.head.channel, live.head.channel);
            assert!(moved.admits(&mut conn, &new_room, &pair.candidate).await?);
        }
        assert!(pair.db.close_channel(&new_room).await?.is_some());
        assert!(pair.db.next_notice(pair.sam, None).await?.is_some());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM account_places")
                .fetch_one(&pair.db.pool)
                .await?,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn signed_membership_outlasts_capacity_but_never_a_departure() -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        let live = pair.live().await?;
        pair.join().await?;
        sqlx::query("UPDATE channel_members SET last_open=1")
            .execute(&pair.db.pool)
            .await?;
        pair.db.sweep().await?;
        assert!(pair.db.join_of(room(), pair.sam).await?.is_none());
        let eligible = || async {
            live.admits(&mut *pair.db.pool.acquire().await?, room(), &pair.candidate)
                .await
        };
        assert!(eligible().await?);
        pair.db
            .suspend(
                crate::db::RestrictionBy::fixture(),
                "Sam",
                crate::history::now() + 3600,
                "review",
            )
            .await?;
        assert!(!eligible().await?);
        pair.db
            .unsuspend(
                crate::db::RestrictionBy::fixture(),
                "Sam",
                crate::history::now(),
            )
            .await?;
        assert!(eligible().await?);
        assert!(pair.db.forget_member(room(), pair.sam).await?);
        pair.db.note_member(room(), pair.sam).await?;
        assert!(!eligible().await?);
        Ok(())
    }

    fn config() -> crate::Config {
        crate::Config {
            domain: HOST.into(),
            ..Default::default()
        }
    }

    impl Pair {
        async fn occupy(&self) -> anyhow::Result<Box<crate::db::groups::tests::Occupants>> {
            Box::pin(crate::db::groups::tests::occupy(
                &self.db,
                &hermod_e2ee::RoomKey::from_bytes([11; 32]),
                &self.owner,
                &self.incoming,
                &self.candidate,
            ))
            .await
        }

        async fn occupied(&self, channel: &Channel) -> anyhow::Result<crate::db::groups::Joined> {
            Ok(crate::db::groups::Joined::load(
                &mut *self.db.pool.acquire().await?,
                &self.room,
                channel,
                &self.candidate,
            )
            .await?
            .unwrap())
        }

        async fn conditional_offer(&self) -> anyhow::Result<Action> {
            let live = self.live().await?;
            let grant = self
                .sign(
                    Change::SuccessorOffer {
                        candidate: self.candidate.clone(),
                    },
                    true,
                )
                .await?;
            let owner = &live.assignment.owner;
            let view = view(
                &mut *self.db.pool.acquire().await?,
                &self.room,
                HOST,
                owner,
                Some(&self.candidate.address),
                None,
            )
            .await?
            .unwrap();
            Ok(self
                .owner
                .sign_conditional_change(
                    &grant.open(&owner.identity).unwrap(),
                    self.occupied(&view.head.channel)
                        .await?
                        .member(&view.head.channel)?,
                    view.place.unwrap(),
                    None,
                )
                .unwrap())
        }

        async fn designate(&self) -> anyhow::Result<(Digest, Action)> {
            self.join().await?;
            self.occupy().await?;
            self.accept_designation().await
        }

        async fn accept_designation(&self) -> anyhow::Result<(Digest, Action)> {
            let submit = self.conditional_offer().await?;
            let Action::Conditional { request: grant, .. } = &submit else {
                panic!()
            };
            let offer = grant.digest();
            assert!(
                !self
                    .run(
                        &Action::Owner {
                            request: grant.clone()
                        },
                        true
                    )
                    .await?
            );
            assert!(self.run(&submit, true).await?);
            let view = view(
                &mut *self.db.pool.acquire().await?,
                &self.room,
                HOST,
                &self.candidate,
                None,
                Some(offer),
            )
            .await?
            .unwrap();
            assert_eq!(view.pending.as_ref(), Some(grant));
            let accept = self
                .sign(
                    Change::SuccessorReply {
                        offer,
                        answer: Reply::Accept,
                    },
                    false,
                )
                .await?;
            assert!(
                !self
                    .run(
                        &Action::Owner {
                            request: accept.clone()
                        },
                        false
                    )
                    .await?
            );
            let action = self
                .incoming
                .sign_conditional_change(
                    &accept.open(&self.candidate.identity).unwrap(),
                    self.occupied(&view.head.channel)
                        .await?
                        .member(&view.head.channel)?,
                    view.place.unwrap(),
                    Some((grant, view.conditional.as_ref().unwrap())),
                )
                .unwrap();
            assert!(self.run(&action, false).await?);
            Ok((offer, action))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settlement_rechecks_every_holding_and_keeps_a_completed_transfer_on_cancel()
    -> anyhow::Result<()> {
        use crate::db::deletion::Fresh;
        use hermod_proto::{
            control::settlement::{AssignmentState, DeleteAccount, DeletionResult, OwnedChannels},
            wire::{AccountRequest as Ask, AccountResult as Answer},
        };
        let pair = Pair::setup().await?;
        pair.join().await?;
        pair.occupy().await?;
        let db = &pair.db;
        let state = crate::AppState::open(std::sync::Arc::new(config()), db.clone(), false).await?;
        let fresh = Fresh::password(0);
        let call = |user, action| db.settlement(&state, user, fresh, action);
        let request = Id::fresh();
        let plan = || Ask::DeletionPlan { request };
        let sam_id = Id::fresh();
        let Some(Answer::DeletionPlan {
            plan: empty,
            challenge: old,
        }) = call(pair.sam, Ask::DeletionPlan { request: sam_id }).await?
        else {
            panic!()
        };
        let finish = |reviewed, challenge| Ask::DeleteAccount {
            confirmation: pair
                .incoming
                .confirm_deletion(&DeleteAccount {
                    reviewed,
                    challenge,
                    confirmed: true,
                    request: Id::fresh(),
                })
                .unwrap(),
        };
        let Some(Answer::DeletionPlan { plan: before, .. }) = call(pair.kim, plan()).await? else {
            panic!()
        };
        assert_eq!(before.total, 1);
        let page = |snapshot| Ask::OwnedChannels {
            page: OwnedChannels {
                plan: request,
                snapshot,
                offset: 0,
            },
        };
        let Some(Answer::OwnedPage { page: first }) = call(pair.kim, page(before.snapshot)).await?
        else {
            panic!()
        };
        let live = pair.live().await?;
        assert_eq!(first.rows[0].channel, live.head.channel);
        assert!(first.rows[0].public_name.is_none());
        assert_eq!(first.rows[0].state, AssignmentState::Active);
        let roster = live
            .state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![admin(&pair.candidate)]);
        let next = Carried {
            roster: pair.owner.sign_roster(&roster),
            rules: None,
        };
        let grant = pair
            .sign(
                Change::HandoverOffer {
                    candidate: pair.candidate.clone(),
                    next_roster: next.roster.clone(),
                },
                true,
            )
            .await?;
        assert!(
            pair.run(
                &Action::Owner {
                    request: grant.clone()
                },
                true
            )
            .await?
        );
        assert!(call(pair.kim, page(before.snapshot)).await?.is_none());
        let Some(Answer::DeletionPlan { plan: pending, .. }) = call(pair.kim, plan()).await? else {
            panic!()
        };
        let Some(Answer::OwnedPage { page: offered }) =
            call(pair.kim, page(pending.snapshot)).await?
        else {
            panic!()
        };
        assert_eq!(offered.rows[0].state, AssignmentState::AwaitingConsent);
        let reply = pair
            .sign(
                Change::HandoverReply {
                    offer: grant.digest(),
                    answer: Reply::Accept,
                    carried_rules: None,
                },
                false,
            )
            .await?;
        let transfer = TransferComplete {
            consent: Consent {
                offer: grant,
                reply,
            },
            next,
        };
        assert!(
            pair.run(
                &Action::TransferComplete {
                    transfer: Box::new(transfer)
                },
                false
            )
            .await?
        );
        assert!(call(pair.sam, finish(empty, old)).await?.is_none());
        assert!(db.account_by_id(pair.sam).await?.is_some());
        let Some(Answer::DeletionPlan { plan: done, .. }) = call(pair.kim, plan()).await? else {
            panic!()
        };
        let Some(Answer::OwnedPage { page: last }) = call(pair.kim, page(done.snapshot)).await?
        else {
            panic!()
        };
        assert_eq!(last.rows[0].holding, pair.holding);
        assert!(matches!(
            last.rows[0].state,
            AssignmentState::Settled { .. }
        ));
        assert!(
            call(pair.sam, Ask::CancelDeletion { plan: request })
                .await?
                .is_none()
        );
        assert!(matches!(
            call(pair.kim, Ask::CancelDeletion { plan: request }).await?,
            Some(Answer::DeletionResult {
                decision: DeletionResult::Canceled { .. }
            })
        ));
        assert!(db.begin_settlement(pair.sam, HOST).await.is_err());
        let Some(Answer::DeletionPlan {
            plan: again,
            challenge,
        }) = call(pair.kim, plan()).await?
        else {
            panic!()
        };
        assert_eq!(again.total, 0);
        let confirmation = pair
            .owner
            .confirm_deletion(&DeleteAccount {
                reviewed: again,
                request: Id::fresh(),
                challenge,
                confirmed: true,
            })
            .unwrap();
        let digest = confirmation.digest();
        assert!(matches!(
            call(pair.kim, Ask::DeleteAccount { confirmation }).await?,
            Some(Answer::DeletionResult {
                decision: DeletionResult::Deleted { .. }
            })
        ));
        assert!(db.deletion_result(digest).await?.is_some());
        sqlx::query("UPDATE deletion_results SET expires=0")
            .execute(&db.pool)
            .await?;
        assert!(db.deletion_result(digest).await?.is_none());
        db.sweep().await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM deletion_results")
                .fetch_one(&db.pool)
                .await?,
            0
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn staff_confirmation_cannot_follow_a_reused_name_or_login() -> anyhow::Result<()> {
        use crate::admin::{Answer, apply};
        use hermod_proto::{AdminRequest, ServerMessage, ServerRole};
        let pair = Pair::setup().await?;
        pair.designate().await?;
        let db = &pair.db;
        let server =
            crate::AppState::open(std::sync::Arc::new(config()), db.clone(), false).await?;
        let staff = db.create_user("Pat", "a password").await?.id;
        let login = Some(Id::fresh());
        let first = Id::fresh();
        let second = Id::fresh();
        let request = |name: &str, operation| AdminRequest::ReviewClosure {
            name: name.into(),
            operation,
        };
        db.set_role("Pat", Some(ServerRole::Moderator)).await?;
        assert!(
            apply(&server, staff, request("Kim", first), login)
                .await
                .is_err()
        );
        db.set_role("Pat", Some(ServerRole::Admin)).await?;
        assert!(
            apply(&server, staff, request("Pat", first), login)
                .await
                .is_err()
        );
        let server = &server;
        let review = |operation| async move {
            let Ok(Answer::Review(review)) =
                apply(server, staff, request("kim", operation), login).await
            else {
                panic!("expected a review")
            };
            let ServerMessage::ClosureReview {
                name,
                operation: seen,
                subject,
            } = *review
            else {
                panic!()
            };
            assert_eq!(seen, operation);
            assert_eq!(name, "Kim");
            subject
        };
        let subject = review(first).await;
        let stale = review(second).await;
        let finish = |operation, subject, confirmed| AdminRequest::FinalClosure {
            name: "Kim".into(),
            operation,
            subject,
            confirmed,
        };
        for (action, session) in [
            (finish(first, subject, false), login),
            (finish(second, subject, true), login),
            (finish(first, subject, true), Some(Id::fresh())),
            (finish(first, subject, true), None),
        ] {
            assert!(apply(server, staff, action, session).await.is_err());
        }
        assert!(db.account_by_id(pair.kim).await?.is_some());
        assert!(matches!(
            apply(server, staff, finish(first, subject, true), login).await,
            Ok(Answer::Done(_))
        ));
        assert!(db.account_by_id(pair.kim).await?.is_none());
        assert_eq!(
            db.channel_by_room(room())
                .await?
                .unwrap()
                .1
                .unwrap()
                .admins(None)
                .unwrap()
                .roster
                .admins,
            [admin(&pair.candidate)]
        );
        let later = db.create_user("Kim", "a password").await?.id;
        db.set_identity(later, &pair.owner.identity_info()).await?;
        assert!(
            apply(server, staff, finish(second, stale, true), login)
                .await
                .is_err()
        );
        assert!(
            apply(
                server,
                staff,
                finish(first, subject, true),
                Some(Id::fresh())
            )
            .await
            .is_err()
        );
        assert!(matches!(
            apply(server, staff, finish(first, subject, true), login).await,
            Ok(Answer::Done(_))
        ));
        assert!(db.account_by_id(later).await?.is_some());
        let audit = sqlx::query_as::<_, (String, String)>(
            "SELECT about,detail FROM admin_actions WHERE action='closed the account'",
        )
        .fetch_all(&db.pool)
        .await?;
        assert_eq!(audit, [(format!("kim@{HOST}"), String::new())]);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_suspended_successor_inherits_the_freeze_and_continues_the_unchanged_roster()
    -> anyhow::Result<()> {
        use hermod_proto::control::transfer::ContinueRoster;
        let pair = Pair::setup().await?;
        pair.designate().await?;
        let db = &pair.db;
        let prior = pair.live().await?.state;
        let now = crate::history::now();
        db.suspend(
            crate::db::RestrictionBy::fixture(),
            "Sam",
            now + 3600,
            "review",
        )
        .await?;
        assert!(!db.channel_suspended(room()).await?);
        db.operator_closure(pair.kim, &config()).await?;
        assert!(db.find_user("Kim").await?.is_none());
        assert!(db.channel_suspended(room()).await?);
        db.reconcile_authority(HOST).await?;
        let state = db.channel_by_room(room()).await?.unwrap().1.unwrap();
        assert_eq!(state.rosters, prior.rosters);
        let admins = state.admins(None).unwrap();
        assert_eq!(admins.roster.admins, [admin(&pair.candidate)]);
        assert!(db.next_notice(pair.sam, None).await?.is_some());
        assert!(db.begin_settlement(pair.sam, HOST).await.is_err());
        assert!(db.set_channel_state(HOST, room(), &prior).await.is_err());
        db.unsuspend(crate::db::RestrictionBy::fixture(), "Sam", now)
            .await?;
        let view = view(
            &mut *db.pool.acquire().await?,
            room(),
            HOST,
            &pair.candidate,
            None,
            None,
        )
        .await?
        .unwrap();
        let roster = pair
            .incoming
            .sign_roster(&admins.next().unwrap().roster(admins.roster.admins));
        let authority = pair
            .incoming
            .sign_owner_change(&OwnerChange {
                authority: view.head.clone(),
                actor: pair.candidate.clone(),
                assignment: view.assignment,
                operation: Id::fresh(),
                change: Change::ContinueRoster {
                    next_roster: Digest(roster.hash()),
                    carried_rules: None,
                },
            })
            .unwrap();
        let link = Action::ContinueRoster {
            link: Box::new(ContinueRoster {
                authority,
                next: Carried {
                    roster: roster.clone(),
                    rules: None,
                },
            }),
        };
        let mut tx = db.begin_write().await?;
        assert!(
            apply(
                &mut tx,
                room(),
                HOST,
                &pair.candidate,
                &link,
                view.head.revision
            )
            .await?
        );
        assert!(
            !apply(
                &mut tx,
                room(),
                HOST,
                &pair.candidate,
                &link,
                view.head.revision
            )
            .await?
        );
        tx.commit().await?;
        let current = db.channel_by_room(room()).await?.unwrap().1.unwrap();
        assert_eq!(current.rosters, [roster]);
        assert!(current.inheritance.is_none());
        assert_eq!(
            current.admins(None).unwrap().roster.admins,
            [admin(&pair.candidate)]
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_damaged_grant_blocks_erasure_and_a_missing_link_blocks_authority()
    -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        pair.designate().await?;
        let db = &pair.db;
        let saved: Vec<u8> = sqlx::query_scalar("SELECT acceptance FROM channel_designations")
            .fetch_one(&db.pool)
            .await?;
        sqlx::query("UPDATE channel_designations SET acceptance=x'00'")
            .execute(&db.pool)
            .await?;
        assert!(db.operator_closure(pair.kim, &config()).await.is_err());
        assert!(db.find_user("Kim").await?.is_some());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM signed_standing")
                .fetch_one(&db.pool)
                .await?,
            0
        );
        assert_eq!(
            pair.live().await?.assignment.owner.identity.as_slice(),
            pair.owner.identity_key()
        );
        sqlx::query("UPDATE channel_designations SET acceptance=?")
            .bind(saved)
            .execute(&db.pool)
            .await?;
        let counter: Vec<u8> =
            sqlx::query_scalar("SELECT countersignature FROM channel_designations")
                .fetch_one(&db.pool)
                .await?;
        sqlx::query("UPDATE channel_designations SET countersignature=NULL")
            .execute(&db.pool)
            .await?;
        assert!(db.operator_closure(pair.kim, &config()).await.is_err());
        assert!(db.find_user("kim").await?.is_some());
        // Both signatures are genuine, but this one belongs to the other purpose.
        sqlx::query("UPDATE channel_designations SET countersignature=conditional_transfer")
            .execute(&db.pool)
            .await?;
        assert!(db.operator_closure(pair.kim, &config()).await.is_err());
        assert!(db.find_user("kim").await?.is_some());
        sqlx::query("UPDATE channel_designations SET countersignature=?")
            .bind(counter)
            .execute(&db.pool)
            .await?;
        db.operator_closure(pair.kim, &config()).await?;
        sqlx::query("DELETE FROM conditional_roles")
            .execute(&db.pool)
            .await?;
        assert!(db.channel_by_room(room()).await.is_err());
        assert!(db.operator_closure(pair.sam, &config()).await.is_err());
        assert!(db.find_user("Sam").await?.is_some());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identity_loss_reviews_succession_and_preserves_the_login_and_suspension()
    -> anyhow::Result<()> {
        use crate::db::{RestrictionBy, identity::tests::prepare};
        use hermod_proto::identity::Outcome;
        for suspended in [false, true] {
            let pair = Pair::setup().await?;
            pair.designate().await?;
            let db = &pair.db;
            let server =
                crate::AppState::open(std::sync::Arc::new(config()), db.clone(), false).await?;
            if suspended {
                assert!(
                    db.suspend(
                        RestrictionBy::fixture(),
                        "Kim",
                        crate::history::now() + 3600,
                        "review"
                    )
                    .await?
                );
            }
            let new = AccountSecret::generate();
            let (session, review, change, approvals) = prepare(&server, "kim", None, &new).await?;
            assert!(approvals.is_empty());
            if suspended {
                assert_eq!(review.holdings[0].outcome, Outcome::Delete);
            } else {
                assert!(
                    matches!(&review.holdings[0].outcome,Outcome::Pass{successor,..} if successor==&pair.candidate)
                );
            }
            Box::pin(server.key_log.change_identity(&session, &change))
                .await?
                .deliver(&server);
            db.reconcile_authority(HOST).await?;
            let kim = db.find_user("kim").await?.unwrap();
            assert_eq!(kim.id, pair.kim);
            assert_eq!(kim.suspended_until > crate::history::now(), suspended);
            let state = db.channel_by_room(&pair.room).await?;
            if suspended {
                assert!(state.is_none());
                assert!(
                    db.unsuspend(RestrictionBy::fixture(), "Kim", crate::history::now())
                        .await?
                );
            } else {
                let owners = state
                    .unwrap()
                    .1
                    .unwrap()
                    .admins(None)
                    .unwrap()
                    .roster
                    .admins;
                assert_eq!(owners, vec![admin(&pair.candidate)]);
            }
            db.operator_closure(pair.kim, &config()).await?;
            assert!(db.find_user("Sam").await?.is_some());
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_an_active_suspension_of_the_closing_private_owner_overrides_a_grant()
    -> anyhow::Result<()> {
        use crate::db::{Maker, RestrictionBy};
        for resume in [false, true] {
            let pair = Pair::setup().await?;
            pair.designate().await?;
            let db = &pair.db;
            let separate = hermod_e2ee::RoomKey::random();
            let roster = NextRoster::first(&separate.id()).roster(vec![admin(&pair.candidate)]);
            let state =
                ChannelState::start(&separate.id(), pair.incoming.sign_roster(&roster)).unwrap();
            assert_eq!(
                db.create_private_channel(
                    HOST,
                    &separate.auth_key(),
                    &state,
                    Maker {
                        user_id: pair.sam,
                        private_per_account: 0,
                        staff: false
                    },
                    Reach::Federated
                )
                .await?,
                Ok(true)
            );
            let now = crate::history::now();
            assert!(
                db.suspend(RestrictionBy::fixture(), "Kim", now + 3600, "review")
                    .await?
            );
            // A later independent disable cannot hide the active suspension.
            assert!(
                db.set_disabled(RestrictionBy::fixture(), "Kim", true)
                    .await?
            );
            if resume {
                assert!(db.unsuspend(RestrictionBy::fixture(), "Kim", now).await?);
                assert!(
                    db.set_disabled(RestrictionBy::fixture(), "Kim", false)
                        .await?
                );
            }
            db.operator_closure(pair.kim, &config()).await?;
            db.reconcile_authority(HOST).await?;
            assert!(db.find_user("Kim").await?.is_none());
            assert!(db.find_user("Sam").await?.is_some());
            assert_eq!(
                db.channel_by_room(&separate.id()).await?.unwrap().1,
                Some(state)
            );
            let channel = db.channel_by_room(room()).await?;
            if resume {
                let inherited = channel.unwrap().1.unwrap();
                assert_eq!(
                    inherited.admins(None).unwrap().roster.admins,
                    [admin(&pair.candidate)]
                );
            } else {
                assert!(channel.is_none());
                assert_eq!(
                    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM conditional_roles")
                        .fetch_one(&db.pool)
                        .await?,
                    0
                );
            }
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn withdrawal_and_closure_choose_one_outcome_even_after_reopening() -> anyhow::Result<()>
    {
        async fn withdraw(
            db: &Db,
            actor: &Account,
            action: &Action,
            revision: u64,
        ) -> anyhow::Result<bool> {
            let mut tx = db.begin_write().await?;
            let accepted = apply(&mut tx, room(), HOST, actor, action, revision).await?;
            if accepted {
                tx.commit().await?;
            }
            Ok(accepted)
        }
        for order in 0..3 {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("control.db");
            let pair = Pair::in_db(Db::open(&path).await?).await?;
            let (offer, _) = pair.designate().await?;
            let revision = pair.live().await?.head.revision;
            let action = Action::Owner {
                request: pair
                    .sign(
                        Change::SuccessorReply {
                            offer,
                            answer: Reply::Withdraw,
                        },
                        false,
                    )
                    .await?,
            };
            let db = &pair.db;
            let cfg = config();
            let cancel = withdraw(db, &pair.candidate, &action, revision);
            let close = Box::pin(db.operator_closure(pair.kim, &cfg));
            let won = match order {
                0 => {
                    assert!(cancel.await?);
                    close.await?;
                    true
                }
                1 => {
                    close.await?;
                    assert!(!cancel.await?);
                    false
                }
                _ => {
                    let (withdrew, ()) = tokio::try_join!(cancel, close)?;
                    withdrew
                }
            };
            let before = db.channel_by_room(room()).await?.and_then(|(_, s)| s);
            assert_eq!(before.is_none(), won);
            if let Some(state) = &before {
                assert_eq!(
                    state.admins(None).unwrap().roster.admins,
                    [admin(&pair.candidate)]
                );
            }
            db.close().await;
            let reopened = Db::open(&path).await?;
            reopened.reconcile_authority(HOST).await?;
            assert!(!withdraw(&reopened, &pair.candidate, &action, revision).await?);
            assert!(reopened.operator_closure(pair.kim, &cfg).await.is_err());
            assert_eq!(
                reopened.channel_by_room(room()).await?.and_then(|(_, s)| s),
                before
            );
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM conditional_roles")
                    .fetch_one(&reopened.pool)
                    .await?,
                i64::from(!won)
            );
            reopened.close().await;
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pending_offer_preserves_the_grant_but_cancellation_and_withdrawal_end_it()
    -> anyhow::Result<()> {
        for by_owner in [true, false] {
            let pair = Pair::setup().await?;
            let (offer, accepted) = pair.designate().await?;
            let before = pair.live().await?;
            let owner = &before.assignment.owner;
            let pending = pair.conditional_offer().await?;
            // Take both paths from the same signed grant. A pending
            // replacement does not revoke the accepted designation.
            let staged = {
                let mut tx = pair.db.begin_write().await?;
                assert!(
                    apply(
                        &mut tx,
                        &pair.room,
                        HOST,
                        owner,
                        &pending,
                        before.head.revision
                    )
                    .await?
                );
                let v = view(
                    &mut tx,
                    &pair.room,
                    HOST,
                    owner,
                    Some(&pair.candidate.address),
                    None,
                )
                .await?
                .unwrap();
                assert!(v.pending.is_some());
                assert_eq!(v.successor.as_ref().unwrap().offer.digest(), offer);
                tx.rollback().await?;
                v
            };
            let change = if by_owner {
                Change::SuccessorClear { offer }
            } else {
                Change::SuccessorReply {
                    offer,
                    answer: Reply::Withdraw,
                }
            };
            let cancel = Action::Owner {
                request: pair.sign(change, by_owner).await?,
            };
            assert!(pair.run(&cancel, by_owner).await?);
            let cancelled = view(
                &mut *pair.db.pool.acquire().await?,
                &pair.room,
                HOST,
                owner,
                Some(&pair.candidate.address),
                None,
            )
            .await?
            .unwrap();
            assert_eq!(cancelled.head.revision, before.head.revision + 1);
            assert_eq!(cancelled.head, staged.head);
            assert_eq!(cancelled.assignment, staged.assignment);
            assert_eq!(cancelled.place, staged.place);
            assert!(cancelled.successor.is_none() && cancelled.pending.is_none());
            assert_eq!(before.state, pair.live().await?.state);
            // Neither a competing offer nor the original acceptance
            // can restore the cancelled grant on the next revision.
            assert!(!pair.run(&pending, true).await?);
            assert!(!pair.run(&accepted, false).await?);
            pair.db.operator_closure(pair.kim, &config()).await?;
            assert!(pair.db.channel_by_room(room()).await?.is_none());
            assert!(pair.db.find_user("Sam").await?.is_some());
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_the_successor_without_another_grant_ends_the_channel_once()
    -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        pair.designate().await?;
        let db = &pair.db;
        db.operator_closure(pair.kim, &config()).await?;
        assert!(db.channel_by_room(room()).await?.is_some());
        db.operator_closure(pair.sam, &config()).await?;
        assert!(db.channel_by_room(room()).await?.is_none());
        assert!(db.operator_closure(pair.sam, &config()).await.is_err());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM conditional_roles")
                .fetch_one(&db.pool)
                .await?,
            0
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn leaving_the_channel_or_server_or_a_ban_lapses_an_accepted_successor_and_tells_the_owner()
    -> anyhow::Result<()> {
        enum Departure {
            Leave,
            Close,
            Ban,
        }
        for departure in [Departure::Leave, Departure::Close, Departure::Ban] {
            let pair = Pair::setup().await?;
            let (offer, accept) = pair.designate().await?;
            assert!(pair.db.next_notice(pair.kim, None).await?.is_none());
            if matches!(departure, Departure::Ban) {
                sqlx::query("UPDATE channel_members SET last_open=1")
                    .execute(&pair.db.pool)
                    .await?;
                pair.db.sweep().await?;
                assert!(pair.db.join_of(room(), pair.sam).await?.is_none());
                let mut state = pair.live().await?.state;
                let mut rules = hermod_proto::moderation::Policy {
                    room: room().into(),
                    version: 1,
                    roster: 1,
                    banned: vec![pair.candidate.address.clone()],
                    ..Default::default()
                };
                // A valid signature for the wrong kind must neither
                // cancel the grant nor obstruct later account closure.
                state.policy = Some(pair.owner.sign_policy(&rules));
                assert!(
                    pair.db
                        .set_channel_state(HOST, room(), &state)
                        .await
                        .is_err()
                );
                assert_eq!(
                    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM channel_designations")
                        .fetch_one(&pair.db.pool)
                        .await?,
                    1
                );
                rules.private = true;
                state.policy = Some(pair.owner.sign_policy(&rules));
                pair.db.set_channel_state(HOST, room(), &state).await?;
                assert_eq!(
                    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM account_places")
                        .fetch_one(&pair.db.pool)
                        .await?,
                    0
                );
            } else if matches!(departure, Departure::Close) {
                pair.db.begin_settlement(pair.sam, HOST).await?;
                pair.db
                    .erase_settled(
                        pair.sam,
                        &crate::Config {
                            domain: HOST.into(),
                            ..Default::default()
                        },
                    )
                    .await?;
            } else {
                assert!(pair.db.forget_member(room(), pair.sam).await?);
                pair.join().await?;
                assert!(!pair.run(&accept, false).await?);
            }
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM channel_designations")
                    .fetch_one(&pair.db.pool)
                    .await?,
                0
            );
            let Some(hermod_proto::ServerMessage::AccountControl { answer }) =
                pair.db.next_notice(pair.kim, None).await?
            else {
                panic!("missing notice")
            };
            assert!(
                matches!(*answer,wire::AccountResult::Change{notice:MemberNotice{change:ChannelNotice::SuccessorLapsed{offer:which},..}} if which==offer)
            );
            assert!(pair.db.next_notice(pair.sam, None).await?.is_none());
            pair.db.operator_closure(pair.kim, &config()).await?;
            assert!(pair.db.channel_by_room(room()).await?.is_none());
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bound_device_must_still_be_current_and_the_offer_cannot_be_replayed_as_a_different_attempt()
    -> anyhow::Result<()> {
        use hermod_e2ee::{Device, RoomKey};
        use hermod_proto::{
            binding::{Attempt, Operation, Pending},
            keys::DeviceEntry,
        };
        let pair = Pair::setup().await?;
        pair.join().await?;
        let live = pair.live().await?;
        let actor = live.assignment.owner;
        let mut device = Device::open(None).await?;
        device.bind(&actor.address).await?;
        device.set_secret(pair.owner.clone()).await?;
        let list = pair.owner.sign_device_list(
            &actor.address,
            1,
            vec![DeviceEntry {
                device: device.id().into(),
                key: device.device_key(),
            }],
        );
        assert!(pair.db.set_device_list(pair.kim, 1, &list, 0, &[]).await?);
        let key = RoomKey::from_bytes([11; 32]);
        let group = device.fresh_group(&key, 1)?;
        let slot = device.enroll(&actor, &group)?;
        let now = crate::history::now();
        let pending = Pending::issue(
            HOST.into(),
            HOST.into(),
            actor,
            group.room.clone(),
            Id::fresh(),
            now,
        )
        .unwrap();
        let proof = slot.proof(&device, HOST, pending.challenge(), &list)?;
        let session = pending.accept(proof.clone(), &list, now).unwrap();
        let attempted = Attempt {
            group: group.clone(),
            base: 0,
            revision: 1,
            control_revision: live.head.revision,
            operation: Operation::Create,
            attempt: Id::fresh(),
        };
        use hermod_proto::objects::{Manifest, Object, Part, Transfer};
        let part = Part {
            manifest: Manifest::describe(
                attempted,
                Transfer::Submit,
                Object::SealedInfo,
                b"sealed",
            )
            .unwrap(),
            index: 0,
            bytes: b"sealed".to_vec(),
        };
        assert!(
            pair.db
                .stage_part(pair.sam, &session, part.clone())
                .await?
                .is_none()
        );
        assert!(matches!(
            pair.db.stage_part(pair.kim, &session, part.clone()).await?,
            Some(wire::Event::Received { .. })
        ));
        let who = Some(pair.candidate.address.as_str());
        assert!(
            pair.db
                .owner_view(pair.sam, &session, who, None)
                .await?
                .is_none()
        );
        assert!(
            pair.db
                .owner_view(pair.kim, &session, who, None)
                .await?
                .is_none()
        );
        // A real group lets us verify the control revision delivered to
        // the next reader, as well as the idempotent control receipt.
        let server = crate::AppState::open(
            std::sync::Arc::new(crate::Config {
                domain: HOST.into(),
                ..Default::default()
            }),
            pair.db.clone(),
            false,
        )
        .await?;
        let proposer = server.key_log.current_proposer().await?;
        let initial = hermod_proto::proposed::Position {
            group: group.clone(),
            epoch: 0,
            revision: 1,
            control_revision: live.head.revision,
        };
        let base = hermod_e2ee::round::Base {
            at: &initial,
            occupied: &[slot.admission(0, Some(0))?],
            channel: &live.head.channel,
            installed: Some(&proposer),
            previous: None,
        };
        let start = device.start_group(&key, &base, &slot)?;
        for part in start.parts() {
            assert!(matches!(
                pair.db.stage_part(pair.kim, &session, part).await?,
                Some(wire::Event::Received { .. })
            ));
        }
        let submit = start.authorize(&device, &proof).unwrap();
        let Some(wire::Event::Status { status }) = pair
            .db
            .group_submit(pair.kim, &session, &submit, &key.auth_key(), &proposer)
            .await?
        else {
            panic!("missing start receipt")
        };
        assert!(device.settle(&status)?);
        let occupied = pair.occupy().await?.position;
        assert!(
            pair.db
                .owner_view(pair.kim, &session, who, None)
                .await?
                .is_some()
        );
        let body = serde_json::to_vec(&pair.conditional_offer().await?)?;
        let mut a = Attempt {
            group,
            revision: occupied.revision,
            control_revision: live.head.revision,
            base: occupied.epoch,
            attempt: Id::fresh(),
            operation: Operation::Control,
        };
        let request = device
            .authorize_change(&proof, a.clone(), body.clone())
            .unwrap();
        assert!(
            pair.db
                .owner_submit(pair.sam, &session, &request)
                .await?
                .is_none()
        );
        for _ in 0..2 {
            assert!(
                matches!(pair.db.owner_submit(pair.kim,&session,&request).await?,Some(wire::Event::Received{request:d}) if d==request.digest())
            );
            let live = pair.db.new_offer(&request).await?;
            assert_eq!(live.len(), 1);
            assert_eq!(live[0].0, pair.sam);
            let saved = pair.db.offers(pair.sam).await?;
            assert_eq!(live[0].1.to_json(), saved[0].to_json());
        }
        a.attempt = Id::fresh();
        let stale = device.authorize_change(&proof, a, body).unwrap();
        let position = || {
            sqlx::query_scalar::<_, Vec<u8>>("SELECT position FROM public_heads")
                .fetch_one(&pair.db.pool)
        };
        let latest: hermod_proto::proposed::Position = serde_json::from_slice(&position().await?)?;
        assert_eq!(latest.epoch, occupied.epoch);
        assert_eq!(latest.revision, occupied.revision + 1);
        assert_eq!(latest.control_revision, pair.live().await?.head.revision);
        assert!(server.group_state(pair.kim, &session).await?.is_some());
        assert!(
            pair.db
                .owner_submit(pair.kim, &session, &stale)
                .await?
                .is_none()
        );
        assert!(pair.db.forget_member(room(), pair.sam).await?);
        let lapsed: hermod_proto::proposed::Position = serde_json::from_slice(&position().await?)?;
        assert_eq!(lapsed.control_revision, latest.control_revision + 1);
        assert_eq!(lapsed.revision, latest.revision + 1);
        assert!(server.group_state(pair.kim, &session).await?.is_some());
        let revoked = pair.owner.sign_device_list(device.address(), 2, vec![]);
        assert!(
            pair.db
                .set_device_list(pair.kim, 2, &revoked, 0, &[])
                .await?
        );
        assert!(
            pair.db
                .owner_view(pair.kim, &session, who, None)
                .await?
                .is_none()
        );
        assert!(
            pair.db
                .owner_submit(pair.kim, &session, &request)
                .await?
                .is_none()
        );
        assert!(
            pair.db
                .stage_part(pair.kim, &session, part)
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_last_device_ends_both_choices_even_if_the_account_rejoins() -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        pair.join().await?;
        let live = pair.live().await?;
        let candidate = Some(pair.candidate.address.as_str());
        // A verified invitation alone supplies no eligible nominee.
        assert!(
            live.admits(&mut *pair.db.pool.acquire().await?, room(), &pair.candidate)
                .await?
        );
        assert!(
            view(
                &mut *pair.db.pool.acquire().await?,
                room(),
                HOST,
                &live.assignment.owner,
                candidate,
                None
            )
            .await?
            .is_none()
        );
        let devices = pair.occupy().await?;
        let (successor, accepted) = Box::pin(pair.accept_designation()).await?;
        let roster = live
            .state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![admin(&pair.candidate)]);
        let next = Carried {
            roster: pair.owner.sign_roster(&roster),
            rules: None,
        };
        let offer = pair
            .sign(
                Change::HandoverOffer {
                    candidate: pair.candidate.clone(),
                    next_roster: next.roster.clone(),
                },
                true,
            )
            .await?;
        assert!(
            pair.run(
                &Action::Owner {
                    request: offer.clone()
                },
                true
            )
            .await?
        );
        let handoff = offer.digest();
        let reply = pair
            .sign(
                Change::HandoverReply {
                    offer: handoff,
                    answer: Reply::Accept,
                    carried_rules: None,
                },
                false,
            )
            .await?;
        let transfer = Action::TransferComplete {
            transfer: Box::new(TransferComplete {
                consent: Consent { offer, reply },
                next,
            }),
        };
        let before = pair.live().await?.head;
        Box::pin(devices.depart(&hermod_e2ee::RoomKey::from_bytes([11; 32]))).await?;
        assert_eq!(pair.live().await?.head.revision, before.revision + 2);
        assert!(!pair.run(&transfer, false).await?);
        assert!(pair.db.offers(pair.sam).await?.is_empty());
        assert!(pair.db.next_notice(pair.sam, None).await?.is_none());
        let notices = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT body FROM member_notices WHERE lifetime=? ORDER BY revision",
        )
        .bind(live.assignment.owner.incarnation.0.as_slice())
        .fetch_all(&pair.db.pool)
        .await?;
        let changes = notices
            .iter()
            .map(|n| serde_json::from_slice::<MemberNotice>(n).unwrap().change)
            .collect::<Vec<_>>();
        assert_eq!(changes.len(), 2);
        assert!(changes.contains(&ChannelNotice::SuccessorLapsed { offer: successor }));
        assert!(changes.contains(&ChannelNotice::HandoverLapsed { offer: handoff }));
        assert!(
            pair.db
                .pending_offers(None, Some(handoff))
                .await?
                .is_empty()
        );
        let live_notices = pair.db.room_notices(room()).await?;
        assert_eq!(live_notices.len(), 1);
        assert_eq!(live_notices[0].0, pair.kim);
        assert_eq!(
            live_notices[0].1.to_json(),
            pair.db
                .next_notice(pair.kim, None)
                .await?
                .unwrap()
                .to_json()
        );
        assert!(
            live.admits(&mut *pair.db.pool.acquire().await?, room(), &pair.candidate)
                .await?
        );
        // Same account, same invitation, new device and admission.
        pair.occupy().await?;
        assert!(!pair.run(&accepted, false).await?);
        assert!(!pair.run(&transfer, false).await?);
        let current = pair.live().await?;
        let v = view(
            &mut *pair.db.pool.acquire().await?,
            room(),
            HOST,
            &current.assignment.owner,
            candidate,
            None,
        )
        .await?
        .unwrap();
        assert!(v.successor.is_none() && v.pending.is_none());
        let (fresh, _) = Box::pin(pair.accept_designation()).await?;
        assert_ne!(fresh, successor);
        pair.db.operator_closure(pair.kim, &config()).await?;
        let state = pair.db.channel_by_room(room()).await?.unwrap().1.unwrap();
        assert_eq!(
            state.admins(None).unwrap().roster.admins,
            [admin(&pair.candidate)]
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lapsed_last_device_cannot_inherit_at_closure() -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        pair.join().await?;
        let devices = pair.occupy().await?;
        Box::pin(pair.accept_designation()).await?;
        Box::pin(devices.depart(&hermod_e2ee::RoomKey::from_bytes([11; 32]))).await?;
        pair.db.operator_closure(pair.kim, &config()).await?;
        assert!(pair.db.channel_by_room(room()).await?.is_none());
        assert!(pair.db.find_user("sam").await?.is_some());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_occupied_phone_preserves_the_designation() -> anyhow::Result<()> {
        let pair = Pair::setup().await?;
        pair.join().await?;
        let mut group = pair.occupy().await?;
        Box::pin(pair.accept_designation()).await?;
        let key = hermod_e2ee::RoomKey::from_bytes([11; 32]);
        Box::pin(group.add_sibling(&key)).await?;
        Box::pin(group.depart(&key)).await?;
        assert!(pair.db.next_notice(pair.kim, None).await?.is_none());
        pair.db.operator_closure(pair.kim, &config()).await?;
        let state = pair.db.channel_by_room(room()).await?.unwrap().1.unwrap();
        assert_eq!(
            state.admins(None).unwrap().roster.admins,
            [admin(&pair.candidate)]
        );
        Ok(())
    }
}
