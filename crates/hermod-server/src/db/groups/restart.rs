//! Rebuild complete restart coverage from live authority, including the
//! Removes deferred to later batches. No amount of waiting is evidence.
use super::{channels::Rules, live::Live, *};
mod activate;
mod delivery;
use crate::{AppState, federation::keys, history::now};
pub(in crate::db) use delivery::grant;
use ed25519_dalek::SigningKey;
use hermod_mls::coverage::{Frozen, Review, Verified};
use hermod_proto::{
    TREE_PART,
    objects::{Manifest, Part, Transfer},
    proposed::{Evidence, Proposed, State},
    restart::{Device, Place, RestartPage, RestartState},
    wire::Request,
};

fn device(session: &Session) -> anyhow::Result<Device> {
    let b = session.binding();
    Ok(Device {
        account: b.challenge.account.clone(),
        id: b.membership.cert.device.clone(),
        key: b.membership.cert.key.as_slice().try_into()?,
    })
}

struct Sources(Vec<(Admission, Evidence)>);
impl Review for Sources {
    fn admission_proofs(&mut self, page: &RestartPage) -> bool {
        // The host checks its authenticated admissions directly. The
        // requesting device's own proof is issued separately.
        page.admissions.is_empty() && page.supporting.is_empty()
    }
    fn supported(&mut self, place: &Admission, evidence: &Evidence) -> bool {
        let Some(i) = self.0.iter().position(|(a, e)| a == place && e == evidence) else {
            return false;
        };
        self.0.swap_remove(i);
        true
    }
}

fn pages(snapshot: Id, proposals: Vec<Proposed>, all: &Sources) -> anyhow::Result<Vec<Vec<u8>>> {
    use std::collections::BTreeMap;
    let mut causes = BTreeMap::new();
    for (_, e) in &all.0 {
        if let Some(prior) = causes.insert(e.id.0, e) {
            ensure!(prior == e, "Conflicting removal source")
        }
    }
    let mut result = Vec::new();
    let empty = || RestartPage {
        snapshot,
        proposals: vec![],
        causes: vec![],
        admissions: vec![],
        supporting: vec![],
    };
    let mut page = empty();
    let mut budget = serde_json::to_vec(&page)?.len();
    for entry in proposals
        .into_iter()
        .map(Ok)
        .chain(causes.into_values().cloned().map(Err))
    {
        let len = match &entry {
            Ok(p) => serde_json::to_vec(p)?,
            Err(e) => serde_json::to_vec(e)?,
        }
        .len()
            + 1;
        if budget + len > Object::RestartEvidence.limit() {
            result.push(serde_json::to_vec(&page)?);
            page = empty();
            budget = serde_json::to_vec(&page)?.len();
        }
        budget += len;
        ensure!(
            budget <= Object::RestartEvidence.limit(),
            "Oversized restart evidence"
        );
        match entry {
            Ok(p) => page.proposals.push(p),
            Err(e) => page.causes.push(e),
        }
    }
    result.push(serde_json::to_vec(&page)?);
    Ok(result)
}

struct View {
    signed: Signed<RestartState>,
    tree: Vec<u8>,
    info: Vec<u8>,
    pages: Vec<Vec<u8>>,
}
impl View {
    async fn make(
        conn: &mut SqliteConnection,
        live: &Live,
        rules: &Rules,
        key: &ServerKey,
        signer: &SigningKey,
        all: &Sources,
    ) -> anyhow::Result<Option<Self>> {
        let room = &live.at.group.room;
        let Some(row) = sqlx::query(
            "SELECT b.state,b.backing,p.snapshot,p.sealed_info,g.generation AS active_generation
            FROM public_heads p JOIN group_batches b USING(room)
            JOIN proposer_generations g ON g.active=1 WHERE p.room=? AND b.revision=?",
        )
        .bind(room)
        .bind(i64::try_from(live.at.revision)?)
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(None);
        };
        let signed: Signed<State> = serde_json::from_slice(row.try_get("state")?)?;
        let Some(selection) = signed.open(&key.key) else {
            return Ok(None);
        };
        let queue: removals::Queue = serde_json::from_slice(row.try_get("backing")?)?;
        if selection.position != live.at
            || !selection.held
            || !selection.matches_roster(&live.places)
            || queue.status.as_ref() != Some(&live.status)
            || i64::try_from(queue.active_generation)?
                != row.try_get::<i64, _>("active_generation")?
            || queue.items.len() != live.places.len()
            || !selection
                .excluded()
                .eq(queue.items.iter().map(|p| &p.target))
        {
            return Ok(None);
        }
        let snapshot = Id(row.try_get::<&[u8], _>("snapshot")?.try_into()?);
        let scope = Attempt {
            group: live.at.group.clone(),
            base: live.at.epoch,
            revision: live.at.revision,
            control_revision: live.at.control_revision,
            operation: Operation::StartOver,
            attempt: selection.batch,
        };
        let describe = |o, bytes: &[u8]| {
            Manifest::describe(scope.clone(), Transfer::Fetch { snapshot }, o, bytes)
                .context("Invalid restart manifest")
        };
        let tree = live.observer.tree()?;
        let info: Vec<u8> = row.try_get("sealed_info")?;
        let pages = pages(snapshot, queue.items, all)?;
        let state = RestartState {
            issuer: selection.issuer,
            authority: rules.head.clone(),
            position: live.at.clone(),
            installed: live.key.generation,
            head: live.signed.clone(),
            snapshot,
            tree: describe(Object::PublicTree, &tree)?,
            sealed_info: describe(Object::SealedInfo, &info)?,
            evidence: pages
                .iter()
                .map(|p| describe(Object::RestartEvidence, p))
                .collect::<anyhow::Result<_>>()?,
        };
        let signed = Signed::sign(&state, signer).context("Restart exceeds manifest limit")?;
        Ok(Some(Self {
            signed,
            tree,
            info,
            pages,
        }))
    }
    fn verified(
        &self,
        live: &Live,
        key: &ServerKey,
        mut sources: Sources,
    ) -> anyhow::Result<Verified> {
        let frozen = Frozen {
            origin: &key.origin(&live.key.domain),
            signed: &self.signed,
            anchor: &live.head,
            tree: &self.tree,
            sealed_info: &self.info,
            pages: &self.pages,
        };
        let current = Current {
            at: &live.at,
            occupied: &live.places,
            installed: Some(&live.status),
        };
        let checked = live
            .observer
            .coverage(&current, &frozen, now(), &mut sources)?;
        ensure!(sources.0.is_empty(), "Incomplete removal evidence");
        Ok(checked)
    }

    fn part(&self, state: &RestartState, m: &Manifest, index: u8) -> Option<Event> {
        let data = if *m == state.tree {
            &self.tree
        } else if *m == state.sealed_info {
            &self.info
        } else {
            &self.pages[state.evidence.iter().position(|p| p == m)?]
        };
        if !m.matches(data) {
            return None;
        }
        Some(Event::Part {
            part: Part {
                manifest: m.clone(),
                index,
                bytes: data.chunks(TREE_PART).nth(usize::from(index))?.to_vec(),
            },
        })
    }
}
struct Checked {
    rules: Rules,
    view: View,
    verified: Verified,
    place: Signed<Place>,
}

impl Checked {
    async fn current(
        conn: &mut SqliteConnection,
        live: &Live,
        who: &Device,
        signer: &SigningKey,
        key: &ServerKey,
    ) -> anyhow::Result<Option<Self>> {
        let room = &live.at.group.room;
        if !live.status.allows_removes()
            || !crate::db::rotation::ready(conn, &live.status).await?
            || live.places.is_empty()
            || !live.held(conn).await?
        {
            return Ok(None);
        }
        let Some(rules) = Rules::load(conn, live).await? else {
            return Ok(None);
        };
        if rules.head.revision != live.at.control_revision
            || rules
                .state
                .rules_for(room, None)
                .is_some_and(|p| !p.allows(&who.account.address))
        {
            return Ok(None);
        }
        let Some(place) = places::continuing(conn, room, &rules.head, &who.account).await? else {
            return Ok(None);
        };
        let all = Sources(removals::causes(conn, live).await?);
        if !live
            .places
            .iter()
            .all(|p| all.0.iter().any(|(a, _)| a == p))
        {
            return Ok(None);
        }
        let Some(view) = View::make(conn, live, &rules, key, signer, &all).await? else {
            return Ok(None);
        };
        let verified = view.verified(live, key, all)?;
        if !verified.coverage().allows(&rules.head, who, &place, now()) {
            return Ok(None);
        }
        let place = Signed::sign(&place, signer).context("Invalid continuing place")?;
        Ok(Some(Self {
            rules,
            view,
            verified,
            place,
        }))
    }
}

impl AppState {
    /// A private attempt may be staged before its destination exists.
    /// This reads only the source. Never probe the proposed id for
    /// collisions until activation and never open it as a side effect.
    pub(crate) async fn stage_restart(
        &self,
        user: i64,
        prior: &Session,
        destination: &Session,
        signed: &Signed<hermod_proto::restart::staging::Stage>,
        mutation: &hermod_proto::wire::Mutation,
    ) -> anyhow::Result<
        Option<(
            hermod_proto::restart::staging::Stage,
            hermod_proto::objects::Commit,
        )>,
    > {
        let b = prior.binding();
        if b.challenge.hub != self.config.domain || !self.db.commits.take(user) {
            return Ok(None);
        }
        let (id, signer) = keys::signing_key(&self.db, &self.config.federation, now()).await?;
        let mut tx = self.db.pool.begin().await?;
        let Some(list) = directory(&mut tx, user, prior).await? else {
            return Ok(None);
        };
        let Some((scope, request, start)) =
            signed.staging(prior, destination, &list, mutation, now())
        else {
            return Ok(None);
        };
        let old = &b.challenge.room;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM restart_views WHERE room=? AND frozen=?)",
        )
        .bind(old)
        .bind(start.frozen.0.as_slice())
        .fetch_one(&mut *tx)
        .await?
        {
            return Ok(None);
        }
        let Some(live) = Live::load(&mut tx, old).await? else {
            return Ok(None);
        };
        let Some(key) = signing_key(&mut tx, &id).await? else {
            return Ok(None);
        };
        let starter = device(prior)?;
        let Some(checked) = Checked::current(&mut tx, &live, &starter, &signer, &key).await? else {
            return Ok(None);
        };
        let state = checked.verified.state();
        if !state.authority.private
            || request
                .checks(
                    &checked.view.signed,
                    state,
                    &key.origin(&b.challenge.hub),
                    &starter,
                    &checked.place,
                    true,
                )
                .is_none()
        {
            return Ok(None);
        }
        Ok(Some((scope, start.create)))
    }

    pub(crate) async fn restart_state(
        &self,
        user: i64,
        session: &Session,
        ask: &Request,
    ) -> anyhow::Result<Option<Event>> {
        let room = &session.binding().challenge.room;
        let (id, signer) = keys::signing_key(&self.db, &self.config.federation, now()).await?;
        let active = self.key_log.current_proposer().await?;
        let mut tx = self.db.begin_write().await?;
        let Some(key) = signing_key(&mut tx, &id).await? else {
            return Ok(None);
        };
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(None);
        }
        // Dispatch recovery requests separately. Nesting succession
        // inside the full grant dispatcher leaves both sets of live
        // group checks on the federation worker's stack.
        if let Request::Succession { request } = ask {
            return Box::pin(delivery::succession(&mut tx, session, request, &signer)).await;
        }
        if let Request::RetiredHandshake { request } = ask {
            return Box::pin(delivery::handshakes::read(
                &mut tx, session, request, &signer,
            ))
            .await;
        }
        if let Request::RestartInvitation { request } = ask
            && !request.lookup(session.binding(), now()).is_some_and(|q| {
                matches!(
                    q.scope.review,
                    hermod_proto::restart::invitation::Review::Approval { .. }
                )
            })
        {
            return Box::pin(delivery::invitations::read(
                &mut tx, session, request, &signer, None,
            ))
            .await;
        }
        if delivery::handles(ask) {
            let event = delivery::answer(&mut tx, session, ask, &signer).await?;
            tx.commit().await?;
            return Ok(event);
        }
        if let Request::RestartResult { attempt } = ask {
            return activate::result(&mut tx, session, attempt).await;
        }
        let Some(live) = Live::load(&mut tx, room).await? else {
            return Ok(None);
        };
        if live.head.channel.host != session.binding().challenge.hub
            || !crate::db::rotation::current(&mut tx, &active).await?
            || !live.status.can_restart_with(&active)
        {
            return Ok(None);
        }
        let Some(checked) =
            Checked::current(&mut tx, &live, &device(session)?, &signer, &key).await?
        else {
            return Ok(None);
        };
        let state = checked.verified.state();
        let answer = match ask {
            Request::RestartState { position } if position == &live.at => {
                sqlx::query(
                    "INSERT INTO restart_views(room,frozen) VALUES(?,?)
                    ON CONFLICT(room) DO NOTHING",
                )
                .bind(room)
                .bind(checked.verified.frozen().0.as_slice())
                .execute(&mut *tx)
                .await?;
                let current: Vec<u8> =
                    sqlx::query_scalar("SELECT frozen FROM restart_views WHERE room=?")
                        .bind(room)
                        .fetch_one(&mut *tx)
                        .await?;
                if current != checked.verified.frozen().0 {
                    return Ok(None);
                }
                Some(Event::RestartState {
                    state: checked.view.signed,
                    place: checked.place,
                })
            }
            Request::Fetch { manifest, index } => checked.view.part(state, manifest, *index),
            Request::RestartInvitation { request } => {
                Box::pin(delivery::invitations::read(
                    &mut tx,
                    session,
                    request,
                    &signer,
                    Some((&live, &checked)),
                ))
                .await?
            }
            Request::RestartReview { position }
                if position == &live.at && state.authority.private =>
            {
                activate::review(&mut tx, &checked, session, None).await?
            }
            Request::ApproveRestart { approval } if state.authority.private => {
                activate::review(&mut tx, &checked, session, Some(approval)).await?
            }
            _ => None,
        };
        tx.commit().await?;
        Ok(answer)
    }
}
