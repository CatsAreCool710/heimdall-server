//! The server alone selects and signs a Remove. A departing device
//! supplies a source fact. It cannot choose a committer or another leaf.
use super::{live::Live, *};
use hermod_proposer::Proposer as Signer;
use hermod_proto::control::Issuance;
use hermod_proto::proposed::{
    Authenticated, Cause, Content, Departure, Evidence, Proposed, State, Target,
};

impl Db {
    pub(crate) async fn departure(
        &self,
        place: &Admission,
        signed: Signed<Departure>,
        user: i64,
        domain: &str,
    ) -> anyhow::Result<Option<Event>> {
        let request = signed.digest();
        let cause = Cause::Left { departure: signed };
        if !place.group.valid() || !cause.covers_departure(place) {
            return Ok(None);
        }
        let room = &place.group.room;
        let mut tx = self.begin_write().await?;
        let who = &place.account;
        let authorized = if user < 0 {
            // The link checked this account's home and incarnation.
            // A departure survives loss of a live session. The signed
            // device key and occupied admission must still match.
            !who.at_home(domain)
                && sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM remote_members m JOIN remote_device_lists d
                    ON m.address=d.address WHERE m.id=? AND d.address=?
                    AND d.lifetime=? AND d.identity=?)",
                )
                .bind(user.checked_neg())
                .bind(&who.address)
                .bind(who.incarnation.0.as_slice())
                .bind(who.identity.as_slice())
                .fetch_one(&mut *tx)
                .await?
        } else {
            authority::principal(&mut tx, &who.address, domain)
                .await?
                .as_ref()
                == Some(who)
                && sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM account_lifetimes
                    WHERE account=? AND incarnation=?)",
                )
                .bind(user)
                .bind(who.incarnation.0.as_slice())
                .fetch_one(&mut *tx)
                .await?
        };
        if !authorized {
            return Ok(None);
        }
        let Some(mut live) = Live::load(&mut tx, room).await? else {
            return Ok(None);
        };
        if !live.places.contains(place) {
            return Ok(None);
        }
        let source = serde_json::to_vec(place)?;
        let digest = Digest::of("leave occupied admission", &[&source]);
        let evidence = Evidence {
            id: Id::fresh(),
            source: cause,
        };
        let wrote = sqlx::query(
            "INSERT INTO removal_causes(room,digest,cause,source)
            VALUES(?,?,?,?) ON CONFLICT(room,digest) DO NOTHING",
        )
        .bind(room)
        .bind(digest.0.as_slice())
        .bind(serde_json::to_vec(&evidence)?)
        .bind(source)
        .execute(&mut *tx)
        .await?;
        if wrote.rows_affected() == 1 {
            self.permits.pause(room);
            live.bump(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(Some(Event::Received { request }))
    }
}

pub(super) async fn causes(
    conn: &mut SqliteConnection,
    live: &Live,
) -> anyhow::Result<Vec<(Admission, Evidence)>> {
    let rows = sqlx::query(
        "SELECT cause,source,roster,witness,idle_signer FROM removal_causes WHERE room=?",
    )
    .bind(&live.at.group.room)
    .fetch_all(&mut *conn)
    .await?;
    let mut all = Vec::new();
    for row in rows {
        let evidence: Evidence = serde_json::from_slice(row.try_get("cause")?)?;
        let target: Admission = serde_json::from_slice(row.try_get("source")?)?;
        let valid = match &evidence.source {
            Cause::GuestEnded { .. } => {
                let roster = row
                    .try_get::<Option<&[u8]>, _>("roster")?
                    .and_then(|v| serde_json::from_slice(v).ok());
                let Some(roster) = roster else { continue };
                if !expiry::verified(conn, live, &target, &evidence.source, &roster).await? {
                    continue;
                }
                true
            }
            Cause::Idle { .. } => {
                idle::verified(
                    conn,
                    live,
                    &target,
                    &evidence.source,
                    row.try_get("idle_signer")?,
                )
                .await?
            }
            Cause::Refused { .. } => {
                let witness = serde_json::from_slice(row.try_get("witness")?)?;
                admissions::verified(conn, live, &target, &witness, &evidence.source).await?
            }
            Cause::Closed { .. } | Cause::Retired { .. } => {
                terminal::verified(conn, live, &target, &evidence).await?
            }
            Cause::Delisted { list, .. } => {
                let current = if let Some(change) = terminal::retired(conn, &target.account).await?
                {
                    change.last == Some(Digest(hermod_proto::keylog::device_list_hash(list)))
                } else {
                    match lists::current(conn, &target).await? {
                        Some(latest) => &latest == list,
                        None => {
                            sqlx::query_scalar::<_, bool>(
                                "SELECT EXISTS(SELECT 1 FROM closed_lifetimes
                        WHERE lifetime=?1 AND identity=?2 AND address=?3 AND final_list=?4
                        UNION ALL SELECT 1 FROM remote_endings WHERE closed
                        AND lifetime=?1 AND identity=?2 AND address=?3 AND final_list=?4)",
                            )
                            .bind(target.account.incarnation.0.as_slice())
                            .bind(target.account.identity.as_slice())
                            .bind(&target.account.address)
                            .bind(
                                Digest::of("closed account directory", &[&list.list])
                                    .0
                                    .as_slice(),
                            )
                            .fetch_one(&mut *conn)
                            .await?
                        }
                    }
                };
                current && evidence.source.covers_delisting(&target, list)
            }
            Cause::Ban { .. } | Cause::Kick { .. } => {
                channels::verified(
                    conn,
                    live,
                    &target,
                    &evidence.source,
                    &serde_json::from_slice(row.try_get("roster")?)?,
                )
                .await?
            }
            Cause::Left { .. } => evidence.source.covers_departure(&target),
        };
        ensure!(
            live.places.contains(&target) && valid,
            "Unverified removal source"
        );
        all.push((target, evidence));
    }
    all.sort_by_key(|(a, e)| (a.leaf, e.id.0));
    Ok(all)
}

// Evaluate the actual encoding at the maximum attempt id width. An
// oversized prefix stays held and deferred, never partially authorized.
fn fits(state: &State) -> bool {
    let Some(backing) = state.ready_batch() else {
        return false;
    };
    let at = &state.position;
    let attempt = Attempt {
        group: at.group.clone(),
        base: at.epoch,
        revision: at.revision,
        control_revision: at.control_revision,
        operation: Operation::Remove,
        attempt: Id::fresh(),
    };
    Authenticated {
        attempt,
        content: Content::Remove { backing },
    }
    .encode(at)
    .is_some()
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Queue {
    pub status: Option<Proposer>,
    // A second rotation changes the key for a fresh start without
    // changing the signer still installed in this group.
    pub active_generation: u64,
    pub items: Vec<Proposed>,
    pub canceled: Vec<hermod_proto::proposed::Cancellation>,
}

pub(super) async fn batch(
    conn: &mut SqliteConnection,
    live: &mut Live,
    issuer: Issuance,
    held: bool,
    active: &Proposer,
    prior: Queue,
) -> anyhow::Result<(State, Queue)> {
    let mut state = State {
        issuer,
        position: live.at.clone(),
        generation: live.key.generation,
        batch: Id::fresh(),
        held,
        remaining: 0,
        deferred: vec![],
        proposals: vec![],
        available: vec![],
        missing: vec![],
        canceled: prior.canceled.clone(),
    };
    let all = causes(conn, live).await?;
    let mut saved = Queue {
        status: Some(live.status.clone()),
        active_generation: active.generation,
        items: vec![],
        canceled: prior.canceled,
    };
    let storage = Storage::new(conn);
    for old in &prior.items {
        live.observer.cancel(&storage, old.target.reference)?;
    }
    if live.status.status == KeyStatus::Revoked {
        for old in prior.items {
            let target = old.target;
            for cause in std::iter::once(target.cause).chain(target.overlaps) {
                if !saved
                    .canceled
                    .iter()
                    .any(|c| c.reference == target.reference && c.cause == cause)
                {
                    saved.canceled.push(hermod_proto::proposed::Cancellation {
                        reference: target.reference,
                        cause,
                        superseding: hermod_proto::proposed::Superseding::Revoked {
                            proposer: live.status.clone(),
                        },
                    });
                }
            }
        }
        state.canceled = saved.canceled.clone();
        return Ok((state, saved));
    }
    if all.is_empty() {
        return Ok((state, saved));
    }
    let current = Current {
        at: &live.at,
        occupied: &live.places,
        installed: Some(&live.status),
    };
    // Live::load checked this exact key against the accepted MLS
    // context. The log may now name a newer key for new groups.
    ensure!(
        live.status.can_restart_with(active),
        "Unexpected installed Remove signer"
    );
    let signer = Signer::load(&Storage::new(conn), &live.status.key)?;
    let crypto = Default::default();
    let mut full = false;
    for chunk in all.chunk_by(|a, b| a.0.leaf == b.0.leaf) {
        let (place, e) = &chunk[0];
        let proposal = match prior.items.iter().find(|item| item.target.place == *place) {
            Some(item) => item.proposal.clone(),
            None => signer.remove(live.observer.target(&current, place)?)?,
        };
        let result =
            live.observer
                .queue(&Provider::new(conn, &crypto), &proposal, place, &current)?;
        let target = Target {
            place: place.clone(),
            cause: e.id,
            reference: result.reference,
            overlaps: chunk[1..].iter().map(|(_, e)| e.id).collect(),
        };
        saved.items.push(Proposed {
            proposal: proposal.clone(),
            target: target.clone(),
        });
        if !full {
            state.proposals.push(Proposed {
                proposal,
                target: target.clone(),
            });
            let added = !state.available.contains(e);
            if added {
                state.available.push(e.clone());
            }
            state.available.sort_by_key(|e| e.id.0);
            if fits(&state) {
                continue;
            }
            state.proposals.pop();
            if added {
                state.available.retain(|v| v.id != e.id);
            }
            full = true;
        }
        live.observer
            .cancel(&Storage::new(conn), result.reference)?;
        state.deferred.push(target);
    }
    state.remaining = state.deferred.len().try_into()?;
    ensure!(
        state.matches_roster(&live.places),
        "Inconsistent proposed removals"
    );
    Ok((state, saved))
}
// Verify both the signed selection and its live sources in the same
// transaction as the merge. Deferred members cannot volunteer either.
pub(super) async fn authorized(
    conn: &mut SqliteConnection,
    live: &Live,
    actor: &Admission,
) -> anyhow::Result<Option<State>> {
    let room = &live.at.group.room;
    if !live.places.contains(actor) || !live.status.allows_removes() {
        return Ok(None);
    }
    let Some(row) =
        sqlx::query("SELECT state,batch FROM group_batches WHERE room=? AND revision=?")
            .bind(room)
            .bind(i64::try_from(live.at.revision)?)
            .fetch_optional(&mut *conn)
            .await?
    else {
        return Ok(None);
    };
    let signed: Signed<State> = serde_json::from_slice(row.try_get("state")?)?;
    let now = crate::history::now();
    let keys = sqlx::query(
        "SELECT generation,key_id,public_key,valid_from,valid_to FROM signing_generations
        WHERE revoked_at IS NULL AND valid_from<=? AND valid_to>?",
    )
    .bind(now)
    .bind(now)
    .fetch_all(&mut *conn)
    .await?;
    for k in keys {
        let key = hermod_proto::federation::ServerKey {
            id: k.try_get("key_id")?,
            key: k.try_get("public_key")?,
            generation: u64::try_from(k.try_get::<i64, _>("generation")?)?,
            since: k.try_get("valid_from")?,
            expires: k.try_get("valid_to")?,
        };
        let Some(state) = signed.open(&key.key) else {
            continue;
        };
        if !key.origin(&live.key.domain).issued(&state.issuer, now)
            || state.batch.0 != row.try_get::<&[u8], _>("batch")?
            || state.position != live.at
            || state.generation != live.key.generation
            || !state.matches_roster(&live.places)
            || state.excluded().any(|t| t.place == *actor)
            || state.ready_batch().is_none()
        {
            return Ok(None);
        }
        let all = causes(conn, live).await?;
        if all.iter().any(|(a, _)| a == actor)
            || !all.iter().all(|(a, e)| {
                state
                    .excluded()
                    .any(|t| t.place == *a && (t.cause == e.id || t.overlaps.contains(&e.id)))
            })
            || !state.proposals.iter().all(|p| {
                all.iter().any(|(a, e)| {
                    p.target.place == *a && p.target.cause == e.id && state.available.contains(e)
                })
            })
        {
            return Ok(None);
        }
        return Ok(Some(state));
    }
    Ok(None)
}

pub(super) async fn settle(
    conn: &mut SqliteConnection,
    places: &mut Vec<Admission>,
    proposals: &[Proposed],
) -> anyhow::Result<()> {
    for p in proposals {
        let place = &p.target.place;
        let room = &place.group.room;
        let source = serde_json::to_vec(place)?;
        let removed =
            sqlx::query("DELETE FROM group_admissions WHERE room=? AND leaf=? AND admission=?")
                .bind(room)
                .bind(place.leaf)
                .bind(&source)
                .execute(&mut *conn)
                .await?;
        ensure!(
            removed.rows_affected() == 1,
            "Admission changed during removal"
        );
        let cleared = sqlx::query("DELETE FROM removal_causes WHERE room=? AND source=?")
            .bind(room)
            .bind(source)
            .execute(&mut *conn)
            .await?;
        ensure!(cleared.rows_affected() > 0, "Cause changed during removal");
        places.retain(|a| a != place);
    }
    Ok(())
}
