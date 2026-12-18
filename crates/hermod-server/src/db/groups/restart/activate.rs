//! Review stores only signed references. The starter presents the same
//! draft for activation. Never hold a clear joining export for an
//! offline Owner. Every retry checks the live head and all exclusions.
use super::*;
use crate::db::{generations, notices, retirements, rotation};
use hermod_proto::{
    RoomKind,
    control::{Assignment, Issuance, settlement::MemberReason},
    proposed::{Content, ReplayEvidence},
    restart::{
        Restarted, StartOver,
        approval::{Approval, Review as OwnerReview},
    },
};
use sqlx::Connection;

async fn owner(
    conn: &mut SqliteConnection,
    checked: &Checked,
) -> anyhow::Result<Option<Assignment>> {
    let state = checked.verified.state();
    if !state.authority.private || state.authority.transition.is_some() {
        return Ok(None);
    }
    let room = &state.position.group.room;
    let Some(row) = sqlx::query(
        "SELECT holding,address,identity,incarnation FROM channel_owners o
        JOIN channels c ON c.id=o.channel WHERE c.room_id=? AND o.active AND c.name IS NULL",
    )
    .bind(room)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let Some(account) =
        authority::principal(conn, row.try_get("address")?, &state.authority.channel.host).await?
    else {
        return Ok(None);
    };
    if account.incarnation.0 != row.try_get::<&[u8], _>("incarnation")?
        || account.identity != row.try_get::<&[u8], _>("identity")?
    {
        return Ok(None);
    }
    Ok(Some(Assignment {
        owner: account,
        holding: Id(row.try_get::<&[u8], _>("holding")?.try_into()?),
    }))
}

struct Candidate<'a> {
    request: &'a Signed<StartOver>,
    head: &'a Signed<Head>,
    starter: &'a Device,
}
impl Candidate<'_> {
    fn review<'a>(&'a self, checked: &'a Checked, assignment: &'a Assignment) -> OwnerReview<'a> {
        OwnerReview {
            state: checked.verified.state(),
            frozen: checked.verified.frozen(),
            channel: &checked.rules.state,
            assignment,
            request: self.request,
            next: self.head,
            starter: self.starter,
        }
    }
    fn event(&self, checked: &Checked) -> Event {
        Event::RestartReview {
            request: self.request.clone(),
            head: self.head.clone(),
            starter: self.starter.clone(),
            place: checked.place.clone(),
        }
    }
}

pub(super) async fn review(
    conn: &mut SqliteConnection,
    checked: &Checked,
    session: &Session,
    answer: Option<&Approval>,
) -> anyhow::Result<Option<Event>> {
    let Some(assignment) = owner(conn, checked).await? else {
        return Ok(None);
    };
    let state = checked.verified.state();
    if assignment.owner != session.binding().challenge.account {
        return Ok(if answer.is_none() {
            Some(Event::WaitingForOwner {
                position: state.position.clone(),
                owner: assignment.owner,
            })
        } else {
            None
        });
    }
    let wanted = match answer {
        None => None,
        Some(a) => {
            let Some(decision) = a.decision.open(&assignment.owner.identity) else {
                return Ok(None);
            };
            Some(decision.request.0.to_vec())
        }
    };
    // A disappeared starter cannot block review of the next request.
    // Leave temporarily unverifiable entries alone until the view changes.
    let mut after = 0i64;
    loop {
        let row = sqlx::query(
            "SELECT rowid,review,approval FROM restart_reviews WHERE frozen=?1
        AND ((?2 IS NULL AND approval IS NULL) OR request=?2) AND rowid>?3 ORDER BY rowid LIMIT 1",
        )
        .bind(checked.verified.frozen().0.as_slice())
        .bind(&wanted)
        .bind(after)
        .fetch_optional(&mut *conn)
        .await?;
        let Some(row) = row else { return Ok(None) };
        after = row.try_get("rowid")?;
        let event = consider(conn, checked, &assignment, &row, answer).await?;
        if event.is_some() || answer.is_some() {
            return Ok(event);
        }
    }
}

async fn consider(
    conn: &mut SqliteConnection,
    checked: &Checked,
    assignment: &Assignment,
    row: &sqlx::sqlite::SqliteRow,
    answer: Option<&Approval>,
) -> anyhow::Result<Option<Event>> {
    let state = checked.verified.state();
    let record: Event = serde_json::from_slice(row.try_get("review")?)?;
    let Event::RestartReview {
        request,
        head,
        starter,
        place,
    } = &record
    else {
        return Ok(None);
    };
    let candidate = Candidate {
        request,
        head,
        starter,
    };
    let review = candidate.review(checked, assignment);
    let Some(first) = head.open(&starter.key) else {
        return Ok(None);
    };
    let Some(current) = places::continuing(
        conn,
        &state.position.group.room,
        &state.authority,
        &starter.account,
    )
    .await?
    else {
        return Ok(None);
    };
    let Some(list) = lists::current(conn, &first.actor).await? else {
        return Ok(None);
    };
    let Some(key) = signing_key(conn, &state.issuer.key).await? else {
        return Ok(None);
    };
    if !checked
        .verified
        .coverage()
        .allows(&state.authority, starter, &current, now())
        || !place.confirms(&current, key.key.as_slice().try_into()?)
        || !list.open(&starter.account.identity).is_some_and(|l| {
            l.address == starter.account.address && l.has(&starter.id, &starter.key)
        })
        || review.destination().is_none()
    {
        return Ok(None);
    }
    let Some(a) = answer else {
        return Ok(Some(record));
    };
    if review.approved(a).is_none() {
        return Ok(None);
    }
    let bytes = serde_json::to_vec(a)?;
    if let Some(saved) = row.try_get::<Option<&[u8]>, _>("approval")? {
        if saved != bytes {
            return Ok(None);
        }
    } else {
        sqlx::query("UPDATE restart_reviews SET approval=? WHERE request=?")
            .bind(bytes)
            .bind(request.digest().0.as_slice())
            .execute(conn)
            .await?;
    }
    Ok(Some(Event::Received {
        request: a.decision.digest(),
    }))
}

pub(super) async fn result(
    conn: &mut SqliteConnection,
    session: &Session,
    a: &Attempt,
) -> anyhow::Result<Option<Event>> {
    let b = session.binding();
    if a.operation != Operation::StartOver || b.challenge.room != a.group.room {
        return Ok(None);
    }
    let Some(row) = sqlx::query(
        "SELECT r.result,r.channel FROM restart_receipts r
        JOIN channels c ON c.id=r.channel WHERE c.room_id=? AND r.generation=? AND r.attempt=?",
    )
    .bind(&a.group.room)
    .bind(i64::try_from(a.group.generation)?)
    .bind(a.attempt.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let Some(live) = Live::load(conn, &a.group.room).await? else {
        return Ok(None);
    };
    if live.at.group != a.group
        || live.head.channel.host != b.challenge.hub
        || !entitled(conn, &live, &device(session)?).await?
    {
        return Ok(None);
    }
    let (accepted, _, event): (Attempt, Digest, Event) =
        serde_json::from_slice(row.try_get("result")?)?;
    Ok((accepted == *a).then_some(event))
}

/// A losing private creator knows only its own proposed room and the
/// previous signed view. Resolve through the immutable channel and
/// conclusive winning receipt, never by a name or an untrusted room id.
async fn completed(
    conn: &mut SqliteConnection,
    who: &Device,
    channel: &Channel,
    start: &StartOver,
) -> anyhow::Result<Option<Event>> {
    if start.starter != *who {
        return Ok(None);
    }
    let Some(row) = sqlx::query(
        "SELECT c.room_id,r.result FROM restart_receipts r
        JOIN channels c ON r.channel=c.id JOIN authority_heads h ON h.channel=c.id
        WHERE h.host=? AND h.creation=? AND h.origin=? AND r.generation=?",
    )
    .bind(&channel.host)
    .bind(channel.creation.0.as_slice())
    .bind(channel.origin_hash.as_slice())
    .bind(i64::try_from(start.create.attempt.group.generation)?)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let (accepted, frozen, event): (Attempt, Digest, Event) =
        serde_json::from_slice(row.try_get("result")?)?;
    if frozen != start.frozen {
        return Ok(None);
    }
    let room = row.try_get::<&str, _>("room_id")?;
    let Some(live) = Live::load(conn, room).await? else {
        return Ok(None);
    };
    if live.at.group != accepted.group
        || live.head.channel != *channel
        || !entitled(conn, &live, who).await?
    {
        return Ok(None);
    }
    Ok(Some(event))
}

pub(super) async fn entitled(
    conn: &mut SqliteConnection,
    live: &Live,
    who: &Device,
) -> anyhow::Result<bool> {
    let room = &live.at.group.room;
    let Some(rules) = Rules::load(conn, live).await? else {
        return Ok(false);
    };
    Ok(rules.head.revision == live.at.control_revision
        && !delivery::excluded(conn, room, who).await?
        && rules
            .state
            .rules_for(room, None)
            .is_none_or(|p| p.allows(&who.account.address))
        && places::continuing(conn, room, &rules.head, &who.account)
            .await?
            .is_some())
}

impl AppState {
    pub(crate) async fn restart_submit(
        &self,
        user: i64,
        session: &Session,
        m: &Mutation,
        auth: &[u8],
    ) -> anyhow::Result<Option<Event>> {
        let a = &m.attempt;
        let room = &a.group.room;
        let starter = device(session)?;
        let domain = &self.config.domain;
        if session.binding().challenge.hub != *domain
            || session.binding().challenge.room != *room
            || auth.len() != 32
            || a.operation != Operation::StartOver
        {
            return Ok(None);
        }
        let Some(list) = directory(&mut *self.db.pool.acquire().await?, user, session).await?
        else {
            return Ok(None);
        };
        let Some(Change::StartOver {
            request,
            head,
            guest,
        }) = m.verified(session, &list, now())
        else {
            return Ok(None);
        };
        let Some(start) = request.open(&starter.key) else {
            return Ok(None);
        };
        let Some(first) = head.open(&starter.key) else {
            return Ok(None);
        };
        let previous =
            sqlx::query_scalar::<_, String>("SELECT room FROM restart_views WHERE frozen=?")
                .bind(start.frozen.0.as_slice())
                .fetch_optional(&self.db.pool)
                .await?;
        let old = previous.as_ref().unwrap_or(room);
        let _one = self.room_locks.lock(std::cmp::min(old, room)).await;
        let _two = if old != room {
            Some(self.room_locks.lock(std::cmp::max(old, room)).await)
        } else {
            None
        };
        let (id, signer) = keys::signing_key(&self.db, &self.config.federation, now()).await?;
        let active = self.key_log.current_proposer().await?;
        let mut tx = self.db.begin_write().await?;
        let Some(key) = signing_key(&mut tx, &id).await? else {
            return Ok(None);
        };
        let time = now();
        let Some(current) = directory(&mut tx, user, session).await? else {
            return Ok(None);
        };
        if current != list
            || m.verified(session, &current, time).is_none()
            || !key.valid_at(time)
            || !rotation::current(&mut tx, &active).await?
        {
            return Ok(None);
        }
        if let Some(answer) = outcome(&mut tx, session, a, m.digest()).await? {
            uploads::discard_attempt(&mut tx, session, a).await?;
            tx.commit().await?;
            return Ok(Some(answer));
        }
        let refuse = |reason| {
            Some(Event::Refused {
                request: m.digest(),
                reason,
            })
        };
        let active_view: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM restart_views WHERE room=? AND frozen=?)",
        )
        .bind(old)
        .bind(start.frozen.0.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        if !active_view {
            let event = completed(&mut tx, &starter, &first.channel, &start).await?;
            uploads::discard_attempt(&mut tx, session, a).await?;
            tx.commit().await?;
            return Ok(event.or_else(|| refuse(Reason::Stale)));
        }
        if !self.db.commits.take(user) {
            return Ok(refuse(Reason::Unavailable));
        }
        let Some(live) = Live::load(&mut tx, old).await? else {
            return Ok(refuse(Reason::Stale));
        };
        let Some(checked) = Checked::current(&mut tx, &live, &starter, &signer, &key).await? else {
            return Ok(refuse(Reason::Stale));
        };
        let state = checked.verified.state();
        let private = state.authority.private;
        if state.authority.channel != first.channel
            || !live.status.can_restart_with(&active)
            || active.domain != *domain
            || request
                .checks(
                    &checked.view.signed,
                    state,
                    &key.origin(domain),
                    &starter,
                    &checked.place,
                    private,
                )
                .is_none()
            || !head.follows(&first, Some((&live.signed, &live.head)))
        {
            return Ok(refuse(Reason::Invalid));
        }
        if private {
            let conflict:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?1)
                OR EXISTS(SELECT 1 FROM channels WHERE room_id=?1) OR EXISTS(SELECT 1 FROM moved_rooms WHERE room=?1)
                OR EXISTS(SELECT 1 FROM room_generations WHERE room=?1)")
                .bind(room).fetch_one(&mut *tx).await?;
            if conflict || !RoomKind::Private.matches(auth, room) {
                return Ok(refuse(Reason::Conflict));
            }
        } else if !RoomKind::Public.matches(auth, room)
            || !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM rooms WHERE id=? AND auth_key=?)",
            )
            .bind(room)
            .bind(auth)
            .fetch_one(&mut *tx)
            .await?
        {
            return Ok(refuse(Reason::Invalid));
        }
        let Some((bytes, pages)) = uploads::assemble(&mut tx, session, &start.create, time).await?
        else {
            return Ok(refuse(Reason::MissingProof));
        };
        let pos = Position {
            group: a.group.clone(),
            epoch: 0,
            revision: a.revision,
            control_revision: a.control_revision,
        };
        let current = Current {
            at: &pos,
            occupied: std::slice::from_ref(&first.actor),
            installed: Some(&active),
        };
        let submission = Submission {
            channel: &first.channel,
            attempt: a,
            actor: &first.actor,
            head: &head,
            prior: Some((&live.signed, &live.head)),
            next_key: None,
            batch: None,
            wire: &bytes[&Object::Commit],
        };
        let mut tentative = tx.begin().await?;
        let crypto = Default::default();
        let Ok(data) = Observer::start(
            &Provider::new(&mut tentative, &crypto),
            &current,
            &bytes[&Object::InitialInfo],
            &bytes[&Object::PublicTree],
            &submission,
        ) else {
            return Ok(refuse(Reason::Invalid));
        };
        if data.content
            != (Content::StartOver {
                previous: state.head.digest(),
                coverage: checked.verified.frozen(),
            })
        {
            return Ok(refuse(Reason::Invalid));
        }
        let (authority, approval) = if private {
            let Some(assignment) = owner(&mut tentative, &checked).await? else {
                return Ok(refuse(Reason::Unavailable));
            };
            let candidate = Candidate {
                request: &request,
                head: &head,
                starter: &starter,
            };
            let review = candidate.review(&checked, &assignment);
            if review.destination().is_none() {
                return Ok(refuse(Reason::Invalid));
            }
            let saved = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT approval FROM restart_reviews
                WHERE frozen=? AND request=? AND approval IS NOT NULL",
            )
            .bind(start.frozen.0.as_slice())
            .bind(request.digest().0.as_slice())
            .fetch_optional(&mut *tentative)
            .await?;
            let Some(raw) = saved else {
                tentative.rollback().await?;
                // Leave no clear start or unaccepted MLS state while waiting.
                let review = serde_json::to_vec(&candidate.event(&checked))?;
                let actor = serde_json::to_vec(&starter)?;
                let inserted = sqlx::query(
                    "INSERT INTO restart_reviews(frozen,request,actor,review)
                    VALUES(?,?,?,?) ON CONFLICT(frozen,actor) DO UPDATE SET review=excluded.review
                    WHERE request=excluded.request AND review=excluded.review",
                )
                .bind(start.frozen.0.as_slice())
                .bind(request.digest().0.as_slice())
                .bind(actor)
                .bind(review)
                .execute(&mut *tx)
                .await?;
                if inserted.rows_affected() != 1 {
                    return Ok(refuse(Reason::Conflict));
                }
                tx.commit().await?;
                return Ok(Some(Event::WaitingForOwner {
                    position: live.at,
                    owner: assignment.owner,
                }));
            };
            let approved: Approval = serde_json::from_slice(&raw)?;
            let Some(applied) = review.approved(&approved) else {
                return Ok(refuse(Reason::Invalid));
            };
            (applied, Some(approved))
        } else {
            (checked.rules.state.clone(), None)
        };
        tentative.commit().await?;
        let receipt = Restarted {
            issuer: Issuance {
                domain: domain.clone(),
                generation: key.generation,
                key: id,
                at: time,
            },
            channel: first.channel.clone(),
            previous: state.head.digest(),
            accepted: request.digest(),
            next: head.digest(),
            approval: approval.as_ref().map(|r| r.decision.digest()),
            attempt: a.clone(),
        };
        let receipt = Signed::sign(&receipt, &signer).context("Invalid restart receipt")?;
        Box::pin(delivery::handshakes::save(
            &mut tx,
            &live,
            &start,
            state.snapshot,
            receipt.digest(),
            time,
        ))
        .await?;
        Box::pin(delivery::invitations::save(
            &mut tx,
            &live,
            room,
            state.snapshot,
            receipt.digest(),
            time,
        ))
        .await?;
        let event = Event::Restarted { receipt };
        let revision = renew(&mut tx, &live, room, auth, &authority).await?;
        let next = Position {
            epoch: 1,
            revision: a.revision.checked_add(1).context("Revision exhausted")?,
            control_revision: revision,
            ..pos
        };
        Accepted {
            at: next.clone(),
            head: &head,
            signer: &first.actor,
            occupied: std::slice::from_ref(&first.actor),
            key: &active,
            info: &bytes[&Object::SealedInfo],
            commit: &bytes[&Object::Commit],
            sealed_join: None,
            manifest: &start.create,
            evidence: ReplayEvidence {
                actor: first.actor.clone(),
                installed: Some(active.clone()),
                successor: None,
                proposals: vec![],
                rosters: vec![],
            },
            starting: true,
        }
        .persist(&mut tx, time)
        .await?;
        if !expiry::admit(&mut tx, user, &head, &first, guest).await? {
            return Ok(refuse(Reason::MissingProof));
        }
        delivery::install(
            &mut tx,
            room,
            &checked,
            hermod_proto::restart::RestartHeaders {
                control: approval.map(|approval| {
                    Box::new(hermod_proto::restart::replay::Control {
                        previous: checked.rules.state.clone(),
                        approval,
                    })
                }),
                state: checked.view.signed.clone(),
                request,
                head,
                starter,
                place: checked.place.clone(),
            },
        )
        .await?;
        for (digest, sealed) in pages {
            sqlx::query("INSERT INTO restart_evidence(room,object,sealed,epoch) VALUES(?,?,?,1)")
                .bind(room)
                .bind(digest.0.as_slice())
                .bind(sealed)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query(
            "INSERT INTO restart_receipts(channel,generation,attempt,result)
            SELECT id,?,?,? FROM channels WHERE room_id=?",
        )
        .bind(i64::try_from(a.group.generation)?)
        .bind(a.attempt.0.as_slice())
        .bind(serde_json::to_vec(&(a, start.frozen, event))?)
        .bind(room)
        .execute(&mut *tx)
        .await?;
        notices::record(&mut tx, room, Some(MemberReason::Restarted)).await?;
        self.db.permits.pause(old);
        self.db.permits.pause(room);
        let answer = finish(tx, session, m, next, Outcome::Accepted, Some(a.attempt)).await?;
        self.rooms.lock().stop_paused();
        Ok(answer)
    }
}

async fn renew(
    conn: &mut SqliteConnection,
    live: &Live,
    room: &str,
    auth: &[u8],
    state: &ChannelState,
) -> anyhow::Result<u64> {
    let old = &live.at.group.room;
    retirements::remember(conn, old, false).await?;
    generations::end(conn, old).await?;
    crate::db::ownership::lapse_unoccupied(conn, old).await?;
    sqlx::query("DELETE FROM join_tickets WHERE room=?")
        .bind(old)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM join_requests WHERE room=?")
        .bind(old)
        .execute(&mut *conn)
        .await?;
    if old != room {
        sqlx::query("UPDATE room_generations SET phase='moved' WHERE room=?")
            .bind(old)
            .execute(&mut *conn)
            .await?;
        for sql in [
            "UPDATE channel_members SET room=? WHERE room=?",
            "UPDATE channel_servers SET room=? WHERE room=?",
            "UPDATE channel_listings SET room=? WHERE room=?",
        ] {
            sqlx::query(sql)
                .bind(room)
                .bind(old)
                .execute(&mut *conn)
                .await?;
        }
        let changed =
            sqlx::query("UPDATE channels SET room_id=?,state=? WHERE room_id=? AND name IS NULL")
                .bind(room)
                .bind(serde_json::to_string(state)?)
                .bind(old)
                .execute(&mut *conn)
                .await?;
        ensure!(changed.rows_affected() == 1, "Channel changed");
    }
    sqlx::query(
        "INSERT INTO rooms(id,auth_key,epoch,group_info,tree,closable)
        VALUES(?,?,1,X'',X'',0)",
    )
    .bind(room)
    .bind(auth)
    .execute(&mut *conn)
    .await?;
    sqlx::query("INSERT INTO room_refreshes(room,said,refreshed_at) VALUES(?,0,?)")
        .bind(room)
        .bind(now())
        .execute(&mut *conn)
        .await?;
    let revision: i64 = sqlx::query_scalar(
        "UPDATE channel_controls SET revision=revision+1,invitation_generation=invitation_generation+1
        WHERE channel=(SELECT id FROM channels WHERE room_id=?) RETURNING revision",
    )
    .bind(room)
    .fetch_one(&mut *conn)
    .await?;
    authority::index(conn, room, &live.key.domain).await?;
    ensure!(
        authority::verified(conn, room).await?,
        "Unverified channel after restart"
    );
    Ok(u64::try_from(revision)?)
}
