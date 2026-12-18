//! Public group writes. The caller holds the room lock and has verified
//! the room key. Every MLS write uses the same SQLite transaction as
//! the admission set, successor snapshot, replay and attempt outcome.
use super::{Db, authority, ownership::directory, places, uploads};
use anyhow::{Context, ensure};
use hermod_mls::{
    observer::{Current, Observer, Predecessor, Submission},
    storage::{Provider, Storage},
};
use hermod_proto::{
    binding::{Admission, Attempt, Channel, Id, Operation, Session},
    federation::ServerKey,
    keylog::{KeyStatus, Proposer},
    moderation::{ChannelState, first_link},
    objects::Object,
    proposed::{Outcome, Position, Reason, Status},
    record::{Digest, Signed},
    restart::Head,
    wire::{Change, Event, Mutation},
};
use sqlx::{Row, SqliteConnection};
mod admissions;
mod announcement;
pub(super) mod cases;
pub(super) mod channels;
pub(super) mod contacts;
mod cutover;
pub(super) mod expiry;
mod idle;
pub(super) mod leaving;
pub(super) mod lists;
mod live;
pub(super) mod moves;
mod nomination;
pub(super) mod permits;
pub(super) use lists::changed as directory_changed;
mod removals;
mod repair;
pub(super) mod replay;
mod restart;
pub(super) use restart::grant;
mod snapshot;
pub(super) mod terminal;

/// The signed self-join selected from the accepted MLS tree. Keep only
/// its signed head and scope with a locally executed closure. No sealed
/// join bytes or admission records go in the private succession reply.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Joined {
    at: Position,
    leaf: Admission,
    head: Signed<Head>,
}

impl Joined {
    pub(super) async fn load(
        conn: &mut SqliteConnection,
        room: &str,
        channel: &Channel,
        account: &hermod_proto::binding::Account,
    ) -> anyhow::Result<Option<Self>> {
        let Some(group) = live::Live::load(conn, room).await? else {
            return Ok(None);
        };
        ensure!(
            &group.head.channel == channel,
            "Inconsistent channel creation"
        );
        Self::select(conn, &group, account).await
    }

    async fn select(
        conn: &mut SqliteConnection,
        group: &live::Live,
        account: &hermod_proto::binding::Account,
    ) -> anyhow::Result<Option<Self>> {
        let channel = &group.head.channel;
        for leaf in group.places.iter().filter(|a| &a.account == account) {
            let Some(proof) = admissions::stored(conn, leaf).await? else {
                continue;
            };
            ensure!(
                proof.scope(channel, leaf).is_some()
                    && hermod_proto::control::CurrentMember::from_join(
                        channel,
                        &group.at,
                        &group.places,
                        leaf,
                        &proof.head,
                    )
                    .is_some(),
                "Inconsistent channel admission"
            );
            return Ok(Some(Self {
                at: group.at.clone(),
                leaf: leaf.clone(),
                head: proof.head,
            }));
        }
        Ok(None)
    }

    /// The saved subset belongs to the tree at execution. A subsequent
    /// device loss cannot undo an ownership change that already took effect.
    pub(super) fn member<'a>(
        &'a self,
        channel: &'a Channel,
    ) -> anyhow::Result<hermod_proto::control::CurrentMember<'a>> {
        hermod_proto::control::CurrentMember::from_join(
            channel,
            &self.at,
            std::slice::from_ref(&self.leaf),
            &self.leaf,
            &self.head,
        )
        .context("Missing signed channel admission")
    }
}

pub(super) async fn signing_key(
    conn: &mut SqliteConnection,
    id: &str,
) -> anyhow::Result<Option<ServerKey>> {
    let Some(r) = sqlx::query(
        "SELECT generation,public_key,valid_from,valid_to FROM signing_generations
        WHERE key_id=? AND revoked_at IS NULL",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(ServerKey {
        id: id.into(),
        generation: u64::try_from(r.try_get::<i64, _>("generation")?)?,
        key: r.try_get("public_key")?,
        since: r.try_get("valid_from")?,
        expires: r.try_get("valid_to")?,
    }))
}

fn actor(session: &Session) -> anyhow::Result<Vec<u8>> {
    let b = session.binding();
    Ok(serde_json::to_vec(&(
        &b.challenge.account,
        &b.membership.cert.device,
        &b.membership.cert.key,
        b.membership_key,
    ))?)
}

async fn outcome(
    conn: &mut SqliteConnection,
    session: &Session,
    a: &Attempt,
    digest: Digest,
) -> anyhow::Result<Option<Event>> {
    let Some(row)=sqlx::query("SELECT actor,digest,result FROM group_attempts WHERE room=? AND generation=? AND attempt=? AND at>?")
        .bind(&a.group.room).bind(i64::try_from(a.group.generation)?).bind(a.attempt.0.as_slice())
        .bind(replay::cutoff(crate::history::now()))
        .fetch_optional(conn).await? else{return Ok(None)};
    ensure!(
        row.try_get::<&[u8], _>("actor")? == actor(session)?
            && row.try_get::<&[u8], _>("digest")? == digest.0,
        "Attempt already used"
    );
    let result: Event = serde_json::from_slice(row.try_get("result")?)?;
    ensure!(
        matches!(&result,Event::Status{status} if status.answers(a,digest)),
        "Conflicting attempt"
    );
    Ok(Some(result))
}

async fn finish(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    session: &Session,
    m: &Mutation,
    current: Position,
    outcome: Outcome,
    winner: Option<Id>,
) -> anyhow::Result<Option<Event>> {
    let a = &m.attempt;
    let digest = m.digest();
    let status = Status {
        attempt: a.clone(),
        submission: digest,
        current,
        outcome,
        winner,
    };
    ensure!(status.answers(a, digest), "Mismatched change result");
    let committed = (status.outcome == Outcome::Accepted)
        .then(|| i64::try_from(status.current.epoch))
        .transpose()?;
    let result = Event::Status {
        status: Box::new(status),
    };
    let now = crate::history::now();
    sqlx::query("DELETE FROM group_attempts WHERE room=? AND generation=? AND attempt=? AND at<=?")
        .bind(&a.group.room)
        .bind(i64::try_from(a.group.generation)?)
        .bind(a.attempt.0.as_slice())
        .bind(replay::cutoff(now))
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO group_attempts(room,generation,attempt,actor,digest,result,at,committed_epoch) VALUES(?,?,?,?,?,?,?,?)")
        .bind(&a.group.room).bind(i64::try_from(a.group.generation)?).bind(a.attempt.0.as_slice()).bind(actor(session)?)
        .bind(digest.0.as_slice()).bind(serde_json::to_vec(&result)?).bind(now).bind(committed).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Some(result))
}

async fn access(
    conn: &mut SqliteConnection,
    session: &Session,
    channel: &Channel,
    a: &Attempt,
) -> anyhow::Result<bool> {
    let ch = &session.binding().challenge;
    let room = &ch.room;
    if channel.host != ch.hub
        || a.group.room != *room
        || sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM moved_rooms WHERE room=?)
         OR EXISTS(SELECT 1 FROM account_lifetimes l JOIN users u ON l.account=u.id
            WHERE l.incarnation=? AND u.suspended_until>unixepoch())",
        )
        .bind(room)
        .bind(ch.account.incarnation.0.as_slice())
        .fetch_one(&mut *conn)
        .await?
    {
        return Ok(false);
    }
    let Some(row)=sqlx::query("SELECT c.id,c.state,c.suspended_at,c.name IS NULL AS private,
        h.host,h.origin,h.creation,x.revision,x.locked,
        EXISTS(SELECT 1 FROM channel_holds WHERE channel=c.id) AS held
        FROM channels c JOIN authority_heads h ON h.channel=c.id JOIN channel_controls x ON x.channel=c.id
        WHERE c.room_id=?").bind(room).fetch_optional(&mut *conn).await?
    else {
        // A contact conversation never receives channel powers.
        return Ok(channel.origin_hash==first_link(room) && a.control_revision==0
            && contacts::access(conn,&ch.account,channel,a).await?);
    };
    if !authority::verified(conn, room).await?
        || row.try_get::<Option<&str>, _>("host")? != Some(&ch.hub)
        || row.try_get::<&[u8], _>("creation")? != channel.creation.0
        || row.try_get::<&[u8], _>("origin")? != channel.origin_hash
        || u64::try_from(row.try_get::<i64, _>("revision")?)? != a.control_revision
        || row.try_get::<bool, _>("held")?
        || row.try_get::<i64, _>("suspended_at")? != 0
    {
        return Ok(false);
    }
    let state =
        super::succession::restore(conn, room, serde_json::from_str(row.try_get("state")?)?)
            .await?;
    let rules = state.rules_for(room, None);
    if state.policy.is_some()
        && !rules
            .as_ref()
            .is_some_and(|p| p.allows(&ch.account.address))
    {
        return Ok(false);
    }
    let admission = matches!(
        a.operation,
        Operation::Join | Operation::Create | Operation::Adopt | Operation::StartOver
    );
    // Permission to self-join a public group does not authorize a
    // visitor to create its first leaf. Creation requires an Owner
    // or an already established place, including after re-creation.
    if a.operation == Operation::Create
        || row.try_get::<bool, _>("private")?
        || rules.is_some_and(|p| p.private)
        || (admission && row.try_get::<bool, _>("locked")?)
    {
        return places::admitted(conn, row.try_get("id")?, &ch.account, true).await;
    }
    Ok(true)
}

/// The proof names the earlier signer. Repeat all independent checks
/// available before the observer has imported the first public tree.
pub(super) async fn existing_open(
    conn: &mut SqliteConnection,
    session: &Session,
    frozen: &hermod_proto::wire::Adoption,
) -> anyhow::Result<bool> {
    let b = session.binding();
    let ch = &b.challenge;
    let Some(open) = b.opening.as_ref().filter(|o| o.matches(frozen)) else {
        return Ok(false);
    };
    if cutover::resolve(
        conn,
        &ch.room,
        &ch.account.address,
        ch.account.identity,
        &ch.hub,
    )
    .await?
    .as_ref()
        != Some(&ch.account)
    {
        return Ok(false);
    }
    let Some(Event::Preparation {
        channel,
        revision,
        control_revision,
        ..
    }) = live::prepare(conn, ch).await?
    else {
        return Ok(false);
    };
    let Some(channel) = channel else {
        // An old contact lacks an independent roster. Never treat
        // a missing channel authority as a contact.
        return Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM rooms r JOIN account_lifetimes a ON a.incarnation=?2
             JOIN users u ON u.id=a.account WHERE r.id=?1 AND r.closable AND u.suspended_until<=unixepoch()
             AND NOT EXISTS(SELECT 1 FROM channels WHERE room_id=?1)
             AND NOT EXISTS(SELECT 1 FROM moved_rooms WHERE room=?1))"
        ).bind(&ch.room).bind(ch.account.incarnation.0.as_slice()).fetch_one(conn).await?);
    };
    let check = Attempt {
        group: open.group.clone(),
        base: open.epoch,
        revision,
        control_revision,
        operation: Operation::Adopt,
        attempt: ch.session,
    };
    access(conn, session, &channel, &check).await
}

struct Accepted<'a> {
    at: Position,
    head: &'a Signed<Head>,
    signer: &'a Admission,
    occupied: &'a [Admission],
    key: &'a Proposer,
    info: &'a [u8],
    commit: &'a [u8],
    sealed_join: Option<&'a Vec<u8>>,
    manifest: &'a hermod_proto::objects::Commit,
    evidence: hermod_proto::proposed::ReplayEvidence,
    starting: bool,
}

impl Accepted<'_> {
    async fn persist(&self, conn: &mut SqliteConnection, now: i64) -> anyhow::Result<()> {
        let at = &self.at;
        let room = &at.group.room;
        let generation = i64::try_from(at.group.generation)?;
        let epoch = i64::try_from(at.epoch)?;
        let revision = i64::try_from(at.revision)?;
        let current = Current {
            at,
            occupied: self.occupied,
            installed: Some(self.key),
        };
        // Load the merged state before publishing. A failed adapter write
        // or a disagreement about even one leaf must roll back the lot.
        Observer::load(&Storage::new(conn), &current)?;
        sqlx::query("INSERT INTO room_generations(room,generation,revision,phase,epoch) VALUES(?,?,?,'active',?)
            ON CONFLICT(room) DO UPDATE SET generation=excluded.generation,revision=excluded.revision,
            phase='active',epoch=excluded.epoch,cutover=NULL,opened=NULL")
            .bind(room).bind(generation).bind(revision).bind(epoch).execute(&mut *conn).await?;
        let signed = serde_json::to_vec(&(self.head, &self.signer.device_key))?;
        let key = serde_json::to_vec(self.key)?;
        sqlx::query("INSERT INTO public_heads(room,generation,mls_group,position,signed_head,proposer,snapshot,sealed_info)
            VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(room) DO UPDATE SET position=excluded.position,
            signed_head=excluded.signed_head,proposer=excluded.proposer,snapshot=excluded.snapshot,
            sealed_info=excluded.sealed_info")
            .bind(room).bind(generation).bind(&at.group.group).bind(serde_json::to_vec(at)?)
            .bind(&signed).bind(&key).bind(Id::fresh().0.as_slice()).bind(self.info).execute(&mut *conn).await?;
        if self.evidence.successor.is_some()
            && let Some(old) = &self.evidence.installed
        {
            super::rotation::release(conn, &serde_json::to_vec(old)?).await?;
        }
        for p in self.occupied {
            if !self.starting && p != self.signer {
                continue;
            }
            sqlx::query("INSERT INTO group_admissions(room,leaf,address,lifetime,device,admission,idle_since)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(room,leaf) DO UPDATE SET
                idle_since=excluded.idle_since")
                .bind(room).bind(p.leaf).bind(&p.account.address).bind(p.account.incarnation.0.as_slice())
                .bind(&p.device).bind(serde_json::to_vec(p)?).bind(now).execute(&mut *conn).await?;
        }
        // Only the advancing change can be replayed. The starting clear
        // GroupInfo is deliberately absent, even for a lost reply.
        sqlx::query(
            "INSERT INTO group_replay(room,epoch,accepted,change,evidence) VALUES(?,?,?,?,?)",
        )
        .bind(room)
        .bind(epoch)
        .bind(now)
        .bind(self.commit)
        .bind(
            replay::Saved {
                commit: self.manifest.clone(),
                head: self.head.clone(),
                evidence: self.evidence.clone(),
                sealed_join: self.sealed_join.map(|s| hermod_proto::to_b64(s)),
            }
            .encode()?,
        )
        .execute(&mut *conn)
        .await?;
        replay::prune(conn, room, epoch, now).await?;
        sqlx::query("DELETE FROM group_batches WHERE room=?")
            .bind(room)
            .execute(conn)
            .await?;
        Ok(())
    }
}

impl Db {
    pub(crate) async fn group_status(
        &self,
        user: i64,
        session: &Session,
        a: &Attempt,
        digest: Digest,
    ) -> anyhow::Result<Option<Event>> {
        let mut tx = self.pool.begin().await?;
        if session.binding().challenge.room != a.group.room
            || directory(&mut tx, user, session).await?.is_none()
        {
            return Ok(None);
        }
        if let Some(saved) = outcome(&mut tx, session, a, digest).await? {
            return Ok(Some(saved));
        }
        // A lost submission has no receipt. Echo only the caller's
        // starting position, never a current head from another group.
        // Unknown authorizes no local merge. An exact retry still goes
        // through all of group_submit, including its revision checks.
        Ok(Some(Event::Status {
            status: Box::new(Status {
                attempt: a.clone(),
                submission: digest,
                current: Position {
                    group: a.group.clone(),
                    epoch: a.base,
                    revision: a.revision,
                    control_revision: a.control_revision,
                },
                outcome: Outcome::Unknown,
                winner: None,
            }),
        }))
    }

    pub(crate) async fn group_submit(
        &self,
        user: i64,
        session: &Session,
        m: &Mutation,
        auth: &[u8],
        key: &Proposer,
    ) -> anyhow::Result<Option<Event>> {
        let mut tx = self.begin_write().await?;
        let now = crate::history::now();
        let a = &m.attempt;
        let room = &a.group.room;
        let Some(list) = directory(&mut tx, user, session).await? else {
            return Ok(None);
        };
        let Some(change) = m.verified(session, &list, now) else {
            return Ok(None);
        };
        let digest = m.digest();
        if let Some(answer) = outcome(&mut tx, session, a, digest).await? {
            return Ok(Some(answer));
        }
        // Creation has its own daily quota. A retry of an accepted
        // change returned above, even if the next change must wait.
        if a.operation != Operation::Create && !self.commits.take(user) {
            return Ok(Some(Event::Refused {
                request: digest,
                reason: Reason::Unavailable,
            }));
        }
        if !super::rotation::current(&mut tx, key).await? {
            return Ok(None);
        }
        let Change::Advance {
            commit,
            head,
            guest,
        } = change
        else {
            return repair::replace(tx, session, m, change, key, now).await;
        };
        let Some(signed) = head.open(&session.binding().membership.cert.key) else {
            return Ok(None);
        };
        let public =
            sqlx::query("SELECT name,local FROM channels WHERE room_id=? AND name IS NOT NULL")
                .bind(room)
                .fetch_optional(&mut *tx)
                .await?;
        let bound = match public {
            Some(row) => {
                hermod_proto::RoomKind::Public.matches(auth, room)
                    && hermod_proto::channel_room_id(
                        row.try_get("name")?,
                        &key.domain,
                        super::reach_of(row.try_get("local")?),
                    ) == *room
            }
            None => hermod_proto::RoomKind::Private.matches(auth, room),
        };
        if key.status != KeyStatus::Active
            || key.domain != session.binding().challenge.hub
            || !bound
            || !access(&mut tx, session, &signed.channel, a).await?
        {
            return Ok(None);
        }
        let frozen=sqlx::query("SELECT g.generation,g.revision,g.epoch,g.phase,g.opened,r.auth_key FROM room_generations g
            LEFT JOIN rooms r ON g.room=r.id WHERE g.room=?").bind(room).fetch_optional(&mut *tx).await?;
        let generation = i64::try_from(a.group.generation)?;
        let revision = i64::try_from(a.revision)?;
        let base = i64::try_from(a.base)?;
        let valid = match (a.operation, &frozen) {
            (Operation::Create, None) => generation == 1 && revision == 1 && base == 0,
            (Operation::Create, Some(r)) => {
                matches!(r.try_get::<&str, _>("phase")?, "retired" | "ended")
                    && r.try_get::<i64, _>("generation")?.checked_add(1) == Some(generation)
                    && r.try_get::<i64, _>("revision")? == revision
                    && base == 0
            }
            (Operation::Adopt, Some(r)) if r.try_get::<&str, _>("phase")? == "awaiting" => {
                let Some(start) = super::generations::awaiting(&mut tx, room).await? else {
                    return Ok(Some(Event::Refused {
                        request: digest,
                        reason: Reason::Stale,
                    }));
                };
                session.binding().opening.as_ref().is_some_and(|open| {
                    open.matches(&start)
                        && open.epoch == a.base
                        && open.group == a.group
                        && open.leaf == signed.actor.leaf
                }) && r.try_get::<Option<i64>, _>("opened")?.is_some()
                    && r.try_get::<i64, _>("generation")? == generation
                    && r.try_get::<i64, _>("revision")? == revision
                    && r.try_get::<i64, _>("epoch")? == base
                    && r.try_get::<Option<&[u8]>, _>("auth_key")? == Some(auth)
            }
            (
                Operation::Join | Operation::Rotate | Operation::Renew | Operation::Remove,
                Some(r),
            ) => {
                r.try_get::<&str, _>("phase")? == "active"
                    && r.try_get::<Option<&[u8]>, _>("auth_key")? == Some(auth)
            }
            _ => false,
        };
        let refuse = |reason| {
            Some(Event::Refused {
                request: digest,
                reason,
            })
        };
        if !valid {
            // A concurrent start already won. A bare refusal cannot
            // settle the other device's durable draft. Keep its exact
            // result for authenticated retries, including after restart.
            if matches!(a.operation, Operation::Create | Operation::Adopt)
                && let Some(active) = frozen.as_ref()
                && active.try_get::<&str, _>("phase")? == "active"
                && active.try_get::<i64, _>("generation")? == generation
                && active.try_get::<Option<&[u8]>, _>("auth_key")? == Some(auth)
                && let Some(won) = live::Live::load(&mut tx, room).await?
                && won.head.channel == signed.channel
                && (a.operation != Operation::Create || self.commits.take(user))
                && uploads::consume(&mut tx, session, &commit, now)
                    .await?
                    .is_some()
            {
                let winner = (won.head.attempt.base == a.base).then_some(won.head.attempt.attempt);
                return finish(
                    tx,
                    session,
                    m,
                    won.at,
                    Outcome::Rejected {
                        reason: Reason::Stale,
                    },
                    winner,
                )
                .await;
            }
            return Ok(refuse(Reason::Stale));
        }
        let Some(bytes) = uploads::consume(&mut tx, session, &commit, now).await? else {
            return Ok(refuse(Reason::MissingProof));
        };
        let at = Position {
            group: a.group.clone(),
            epoch: a.base,
            revision: a.revision,
            control_revision: a.control_revision,
        };
        let wire = &bytes[&Object::Commit];
        let adopting = a.operation == Operation::Adopt;
        let starting = adopting || a.operation == Operation::Create;
        let mut installed = (!adopting).then(|| key.clone());
        let mut resulting = key.clone();
        let mut proposals = Vec::new();
        let mut rosters = Vec::new();
        let mut proof = None;
        let occupied = if !starting {
            let Some(previous) = live::Live::load(&mut tx, room).await? else {
                return Ok(refuse(Reason::Stale));
            };
            let rotating = a.operation == Operation::Rotate;
            let retained =
                a.operation == Operation::Remove && previous.status.status == KeyStatus::Retiring;
            if retained {
                resulting = previous.key.clone();
            }
            installed = Some(previous.key.clone());
            if previous.at != at
                || previous.head.channel != signed.channel
                || (previous.key != *key) != (rotating || retained)
                || !super::rotation::ready(&mut tx, &previous.status).await?
                || (!rotating && a.operation != Operation::Remove && previous.held(&mut tx).await?)
            {
                let prior = &previous.head.attempt;
                let winner =
                    (prior.group == a.group && prior.base == a.base).then_some(prior.attempt);
                return finish(
                    tx,
                    session,
                    m,
                    previous.at,
                    Outcome::Rejected {
                        reason: Reason::Stale,
                    },
                    winner,
                )
                .await;
            }
            if rotating
                && (previous.member(session) != Some(&signed.actor)
                    || removals::causes(&mut tx, &previous)
                        .await?
                        .iter()
                        .any(|(a, _)| a == &signed.actor))
            {
                return Ok(refuse(Reason::Unavailable));
            }
            let backing = if a.operation == Operation::Remove {
                let Some(state) = removals::authorized(&mut tx, &previous, &signed.actor).await?
                else {
                    return Ok(refuse(Reason::MissingProof));
                };
                let backing = state.ready_batch().context("Incomplete removal batch")?;
                rosters = channels::rosters(&mut tx, room, &backing.evidence).await?;
                proposals = state.proposals;
                Some(backing)
            } else {
                None
            };
            let change = Submission {
                channel: &signed.channel,
                attempt: a,
                actor: &signed.actor,
                head: &head,
                prior: Some((&previous.signed, &previous.head)),
                next_key: rotating.then_some(key),
                batch: backing.as_ref(),
                wire,
            };
            let current = Current {
                at: &previous.at,
                occupied: &previous.places,
                installed: Some(&previous.key),
            };
            let crypto = Default::default();
            let Ok(data) =
                previous
                    .observer
                    .advance(&Provider::new(&mut tx, &crypto), &current, &change)
            else {
                return Ok(refuse(Reason::Invalid));
            };
            let mut places = previous.places;
            removals::settle(&mut tx, &mut places, &proposals).await?;
            if a.operation == Operation::Join {
                proof = Some(hermod_proto::restart::AdmissionProof {
                    head: head.clone(),
                    sealed_join: bytes[&Object::SealedJoin].clone(),
                    sealed_note: data.sealed_note().context("Missing join note")?.to_vec(),
                });
                if let Some(index) = places
                    .iter()
                    .position(|p| p.membership_key == signed.actor.membership_key)
                {
                    let old = places.remove(index);
                    sqlx::query("DELETE FROM group_admissions WHERE room=? AND leaf=?")
                        .bind(room)
                        .bind(old.leaf)
                        .execute(&mut *tx)
                        .await?;
                }
                places.push(signed.actor.clone());
            }
            places
        } else {
            let info = &bytes[&Object::InitialInfo];
            let tree = &bytes[&Object::PublicTree];
            let initial = if adopting {
                let Ok(old) = Predecessor::verify(&at, info, tree) else {
                    return Ok(refuse(Reason::Invalid));
                };
                // The resolver runs synchronously over authenticated members,
                // using this transaction's view of the home bindings.
                let places = tokio::task::block_in_place(|| {
                    old.admissions(|address, identity| {
                        tokio::runtime::Handle::current()
                            .block_on(cutover::resolve(
                                &mut tx,
                                room,
                                address,
                                identity.try_into().ok()?,
                                &key.domain,
                            ))
                            .ok()
                            .flatten()
                    })
                });
                let Ok(places) = places else {
                    return Ok(refuse(Reason::MissingProof));
                };
                places
            } else {
                vec![signed.actor.clone()]
            };
            let current = Current {
                at: &at,
                occupied: &initial,
                installed: (!adopting).then_some(key),
            };
            let change = Submission {
                channel: &signed.channel,
                attempt: a,
                actor: &signed.actor,
                head: &head,
                prior: None,
                next_key: adopting.then_some(key),
                batch: None,
                wire,
            };
            let crypto = Default::default();
            if Observer::start(
                &Provider::new(&mut tx, &crypto),
                &current,
                info,
                tree,
                &change,
            )
            .is_err()
            {
                return Ok(refuse(Reason::Invalid));
            }
            initial
        };
        let mut next = Position {
            epoch: a.base.checked_add(1).context("Epoch exhausted")?,
            revision: a.revision.checked_add(1).context("Revision exhausted")?,
            ..at
        };
        if a.operation != Operation::Create {
            let done = sqlx::query(
                "UPDATE rooms SET epoch=?,tree=X'',group_info=X'' WHERE id=? AND epoch=?",
            )
            .bind(i64::try_from(next.epoch)?)
            .bind(room)
            .bind(base)
            .execute(&mut *tx)
            .await?;
            ensure!(done.rows_affected() == 1, "Group changed");
        } else {
            if !super::count_room(&mut tx, user).await? {
                return Ok(refuse(Reason::Unavailable));
            }
            let done = sqlx::query(
                "INSERT OR IGNORE INTO rooms(id,auth_key,epoch,group_info,tree,closable)
                VALUES(?1,?2,1,X'',X'',NOT EXISTS(SELECT 1 FROM channels WHERE room_id=?1))",
            )
            .bind(room)
            .bind(auth)
            .execute(&mut *tx)
            .await?;
            if done.rows_affected() != 1 {
                return Ok(refuse(Reason::Conflict));
            }
        }
        Accepted {
            at: next.clone(),
            head: &head,
            signer: &signed.actor,
            occupied: &occupied,
            key: &resulting,
            info: &bytes[&Object::SealedInfo],
            commit: wire,
            sealed_join: bytes.get(&Object::SealedJoin),
            manifest: &commit,
            evidence: hermod_proto::proposed::ReplayEvidence {
                actor: signed.actor.clone(),
                installed,
                successor: matches!(a.operation, Operation::Adopt | Operation::Rotate)
                    .then(|| key.clone()),
                proposals,
                rosters,
            },
            starting,
        }
        .persist(&mut tx, now)
        .await?;
        if a.operation == Operation::Remove
            && super::ownership::lapse_unoccupied(&mut tx, room).await?
        {
            next.control_revision = channels::revision(&mut tx, room).await?;
            sqlx::query("UPDATE public_heads SET position=? WHERE room=?")
                .bind(serde_json::to_vec(&next)?)
                .bind(room)
                .execute(&mut *tx)
                .await?;
        }
        if a.operation == Operation::Renew {
            // Only a newly accepted, verified path update fulfills a
            // refresh. A replay answered above cannot clear later work.
            sqlx::query("DELETE FROM room_dues WHERE room=? AND due=?")
                .bind(room)
                .bind(serde_json::to_string(&hermod_proto::due::Due::Refresh)?)
                .execute(&mut *tx)
                .await?;
        }
        if starting && !contacts::start(&mut tx, &signed, &occupied).await? {
            return Ok(refuse(Reason::Unavailable));
        }
        if matches!(a.operation, Operation::Create | Operation::Join)
            && !expiry::admit(&mut tx, user, &head, &signed, guest).await?
        {
            return Ok(refuse(Reason::MissingProof));
        }
        if let Some(proof) = proof {
            let done = sqlx::query("UPDATE group_admissions SET history_until=?, join_proof=? WHERE room=? AND leaf=? AND admission=?")
                .bind(now.saturating_add(i64::try_from(hermod_proto::handoff::HANDOFF_SECONDS)?))
                .bind(serde_json::to_vec(&proof)?)
                .bind(room).bind(signed.actor.leaf).bind(serde_json::to_vec(&signed.actor)?)
                .execute(&mut *tx).await?;
            ensure!(done.rows_affected() == 1, "Missing joining admission");
        }
        if adopting {
            channels::adopted(&mut tx, room, &signed.channel, &occupied, base).await?;
            for place in &occupied {
                if terminal::apply(&mut tx, place, &key.domain).await? {
                    continue;
                }
                let Some(list) = lists::current(&mut tx, place).await? else {
                    return Ok(refuse(Reason::MissingProof));
                };
                lists::apply(&mut tx, place, &list).await?;
            }
        }
        self.permits.pause(room);
        finish(tx, session, m, next, Outcome::Accepted, Some(a.attempt)).await
    }
}

#[cfg(test)]
pub(super) mod tests;
