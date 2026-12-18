//! Local end of the room challenge. A fresh nonce and the verified
//! membership key are bound to this exact authenticated connection.

use super::{AppState, RoomConnId, history};
use hermod_proto::{
    binding::{Id, Pending, Session},
    wire::{Event, Request},
};
use std::{collections::HashMap, sync::Arc};

/// A subscription survives the proof, but supplies no authorization.
/// Keep only enough public identity to challenge the same open login
/// when its last announced snapshot changes.
struct Watch {
    hub: String,
    home: String,
    account: hermod_proto::binding::Account,
    epoch: u64,
    announced: Option<Id>,
}

#[derive(Default)]
struct Slot {
    pending: Option<Pending>,
    checking: Option<(Id, i64)>,
    current: Option<Arc<Session>>,
    watch: Option<Watch>,
    staged: Option<Box<Staged>>,
}

// Stored only on the authenticated connection. No open room, follower
// subscription or permission to send is created by staging.
struct Staged {
    previous: Id,
    destination: Id,
    scope: hermod_proto::restart::staging::Stage,
    commit: hermod_proto::objects::Commit,
    submission: hermod_proto::record::Digest,
}

impl Slot {
    fn expire(&mut self, now: i64) {
        self.pending = self.pending.take().filter(|p| p.challenge().expires > now);
        self.checking = self.checking.filter(|(_, until)| *until > now);
        self.current = self
            .current
            .take()
            .filter(|s| s.binding().challenge.expires > now);
    }

    fn begin(&mut self, next: Pending) {
        self.staged = None;
        self.checking = None;
        self.pending = Some(next);
    }

    fn take(&mut self, id: Id) -> Option<Pending> {
        let ch = self.pending.as_ref()?.challenge();
        if ch.session != id {
            return None;
        }
        self.checking = Some((id, ch.expires));
        self.pending.take()
    }

    fn install(&mut self, session: Session, now: i64) -> Option<bool> {
        self.expire(now);
        let b = session.binding();
        let ch = &b.challenge;
        if self.checking != Some((ch.session, ch.expires)) {
            return None;
        }
        self.checking = None;
        let same = self.current.as_ref().is_some_and(|s| {
            let old = s.binding();
            old.challenge.account == ch.account
                && old.challenge.hub == ch.hub
                && old.challenge.home == ch.home
                && old.membership == b.membership
                && old.membership_key == b.membership_key
                && old.list_hash == b.list_hash
                && old.list_version == b.list_version
        });
        self.current = Some(Arc::new(session));
        self.staged = None;
        self.watch = None;
        Some(same)
    }
}

#[derive(Default)]
pub(super) struct Binding(HashMap<String, Slot>);

impl Binding {
    fn staged(&self, session: &Session) -> Option<&Staged> {
        let challenge = &session.binding().challenge;
        let slot = self.0.get(&challenge.room)?;
        let stage = slot.staged.as_deref()?;
        (stage.destination == challenge.session
            && self.select(stage.previous).is_some()
            && self.select(stage.destination).is_some())
        .then_some(stage)
    }

    fn store_stage(&mut self, stage: Staged) -> bool {
        if self.select(stage.previous).is_none() || self.select(stage.destination).is_none() {
            return false;
        }
        let Some(slot) = self.0.get_mut(&stage.commit.attempt.group.room) else {
            return false;
        };
        if slot
            .staged
            .as_ref()
            .is_some_and(|s| s.submission != stage.submission)
        {
            return false;
        }
        slot.staged = Some(Box::new(stage));
        true
    }

    fn begin(&mut self, pending: Pending, most: usize) -> bool {
        let room = pending.challenge().room.clone();
        if self.0.len() >= most && !self.0.contains_key(&room) {
            let now = history::now();
            self.0.retain(|_, s| {
                s.expire(now);
                s.watch.is_some()
                    || s.pending.is_some()
                    || s.current.is_some()
                    || s.checking.is_some()
            });
            if self.0.len() >= most {
                return false;
            }
        }
        self.0.entry(room).or_default().begin(pending);
        true
    }
    pub(super) fn session(&self, room: &str) -> Option<Arc<Session>> {
        let s = self.0.get(room)?.current.as_ref()?;
        (s.binding().challenge.expires > history::now()).then(|| s.clone())
    }
    fn select(&self, id: Id) -> Option<Arc<Session>> {
        let at = history::now();
        self.0.values().find_map(|s| {
            let current = s.current.as_ref()?;
            let ch = &current.binding().challenge;
            (ch.session == id && ch.expires > at).then(|| current.clone())
        })
    }
    pub(super) fn confirmed(&self, room: &str) -> bool {
        self.0.get(room).is_some_and(|s| s.watch.is_some())
    }
    pub(super) fn announced(&mut self, room: &str, snapshot: Id, epoch: u64) -> Option<u64> {
        let watch = self.0.get_mut(room)?.watch.as_mut()?;
        watch.announced = Some(snapshot);
        Some(std::mem::replace(&mut watch.epoch, epoch))
    }
    pub(super) fn wake(&mut self, room: &str, snapshot: Id, now: i64) -> Option<Event> {
        let slot = self.0.get_mut(room)?;
        slot.expire(now);
        let w = slot.watch.as_ref()?;
        if w.announced == Some(snapshot)
            || slot.current.is_some()
            || slot.pending.is_some()
            || slot.checking.is_some()
        {
            return None;
        }
        let next = Pending::issue(
            w.hub.clone(),
            w.home.clone(),
            w.account.clone(),
            room.into(),
            Id::fresh(),
            now,
        )?;
        let challenge = next.challenge().clone();
        slot.begin(next);
        Some(Event::Challenge { challenge })
    }
    pub(super) fn forget(&mut self, room: &str) {
        self.0.remove(room);
    }
}

/// An authenticated link supplies the account lifetime. Independently
/// check the home directory, its signatures and its public log. Do
/// this outside both the room mutex and the SQLite writer.
async fn remote_list(
    state: &AppState,
    home: &str,
    who: &hermod_proto::binding::Account,
) -> Option<hermod_proto::SignedDeviceList> {
    let federation = state.federation.as_ref()?;
    let (name, _) = hermod_proto::split_address(&who.address);
    let entry = federation.binding_directory(name, home).await.ok()?;
    let identity = entry.identity?;
    let list = entry.device_list?;
    if hermod_proto::address_key(&entry.name, home) != who.address
        || identity.identity_key != who.identity
        || !identity.verify()
    {
        return None;
    }
    let mut keys = federation.verified_history(home).await.ok()?;
    keys.retain(|k| k.valid_at(crate::history::now()));
    entry
        .log?
        .check(home, &who.address, &identity, Some(&list), &keys, None)
        .ok()?;
    Some(list)
}

// Use the home named by the verified room credential. Only a server
// already following that room receives the query, outside both locks.
pub(crate) async fn resolve_prior(
    state: &AppState,
    member: &hermod_proto::binding::CutoverMember,
    binding: Option<(
        &hermod_proto::binding::Account,
        &hermod_proto::SignedDeviceList,
    )>,
) -> anyhow::Result<Option<hermod_proto::binding::Account>> {
    let Some(home) = member.home() else {
        return Ok(None);
    };
    if home == state.config.domain {
        return state.db.local_adoption(home, member).await;
    }
    let Some(fed) = state.federation.as_ref() else {
        return Ok(None);
    };
    if !state
        .db
        .room_followers(&member.room)
        .await?
        .iter()
        .any(|d| d == home)
    {
        return Ok(None);
    }
    let Ok(Some(answer)) = fed
        .post::<_, Option<hermod_proto::federation::CutoverAccount>>(
            home,
            "/cutover-member",
            member,
        )
        .await
    else {
        return Ok(None);
    };
    if answer.request != member.reference() || !member.matches(&answer.account) {
        return Ok(None);
    }
    let accepted = if let Some((who, list)) = binding {
        if &answer.account != who || answer.ending.is_some() {
            return Ok(None);
        }
        state
            .db
            .bind_prior(member, &answer, Some(list), &[])
            .await?
    } else if answer.ending.is_some() {
        let Ok(trusted) = fed.verified_history(home).await else {
            return Ok(None);
        };
        state.db.bind_prior(member, &answer, None, &trusted).await?
    } else {
        let current = remote_list(state, home, &answer.account).await;
        state
            .db
            .bind_prior(member, &answer, current.as_ref(), &[])
            .await?
    };
    if accepted {
        state.rooms.lock().stop_paused();
    }
    Ok(accepted.then_some(answer.account))
}

/// A refusal can republish a room and read the key log before the
/// request returns. Keep the large dispatch future out of every
/// caller's enclosing state machine, including nested nominations.
pub(crate) fn control(
    state: &AppState,
    conn: RoomConnId,
    user: i64,
    selector: Option<Id>,
    ask: Request,
) -> impl Future<Output = anyhow::Result<Option<Event>>> + Send + '_ {
    Box::pin(dispatch(state, conn, user, selector, ask))
}

async fn dispatch(
    state: &AppState,
    conn: RoomConnId,
    user: i64,
    selector: Option<Id>,
    ask: Request,
) -> anyhow::Result<Option<Event>> {
    if user == 0 {
        return Ok(None);
    }
    if ask.needs_session() != selector.is_some() {
        // A malformed answer also consumes the challenge on that connection.
        if let Request::Bind { proof } = &ask {
            let ch = &proof.binding.challenge;
            if let Some(slot) = state
                .rooms
                .lock()
                .conns
                .get_mut(&conn)
                .filter(|c| c.user_id == user)
                .and_then(|c| c.binding.0.get_mut(&ch.room))
            {
                slot.take(ch.session);
            }
        }
        return Ok(None);
    }
    let host = &state.config.domain;
    let remote = if user < 0 {
        let mut rooms = state.rooms.lock();
        let Some(c) = rooms.conns.get_mut(&conn).filter(|c| c.user_id == user) else {
            return Ok(None);
        };
        let Some(login) = c.remote_login.as_deref() else {
            return Ok(None);
        };
        let Some(home) = hermod_proto::split_address(&c.account).1 else {
            return Ok(None);
        };
        if !ask.routed(host, home, login, selector) {
            if let Request::Bind { proof } = &ask {
                let ch = &proof.binding.challenge;
                if let Some(slot) = c.binding.0.get_mut(&ch.room) {
                    slot.take(ch.session);
                }
            }
            return Ok(None);
        }
        Some((home.to_owned(), login.account.clone()))
    } else {
        None
    };
    let session = selector.and_then(|id| {
        state
            .rooms
            .lock()
            .conns
            .get(&conn)
            .filter(|c| c.user_id == user)
            .and_then(|c| c.binding.select(id))
    });
    if selector.is_some() && session.is_none() {
        return Ok(None);
    }
    match ask {
        Request::ContactIdentity { address } => {
            if user < 0 {
                let Some(local) = state
                    .db
                    .find_user(hermod_proto::split_address(&address).0)
                    .await?
                else {
                    return Ok(None);
                };
                if state.db.is_local_account(local.id).await? {
                    return Ok(None);
                }
            }
            state.db.contact_identity(&address, host).await
        }
        Request::ConfirmContact { .. } | Request::ContactStatus { .. } => {
            let Some(session) = session else {
                return Ok(None);
            };
            let _writing = state
                .room_locks
                .lock(&session.binding().challenge.room)
                .await;
            state.contact(user, &session, &ask).await
        }
        Request::Volunteer { position, batch } => {
            let Some(session) =
                session.filter(|s| s.binding().challenge.room == position.group.room)
            else {
                return Ok(None);
            };
            super::nomination::volunteer(state, conn, user, session, &position, batch).await
        }
        Request::DueRefused { refusal } => {
            let Some(session) = session else {
                return Ok(None);
            };
            super::nomination::refused(state, conn, user, session, &refusal).await
        }
        Request::RemoveWanted { report } => {
            let Some(session) = session else {
                return Ok(None);
            };
            let room = &session.binding().challenge.room;
            let _writing = state.room_locks.lock(room).await;
            if !state.rooms.lock().is_open(conn, room) || !state.db.commits.take(user) {
                return Ok(Some(Event::Refused {
                    request: report.digest(),
                    reason: hermod_proto::proposed::Reason::Unavailable,
                }));
            }
            let event = state.db.refused_admission(user, &session, &report).await?;
            if matches!(event, Event::Received { .. }) {
                state.rooms.lock().stop_paused();
                super::nomination::publish(state, room, history::now(), false).await?;
            }
            Ok(Some(event))
        }
        Request::Leave { place, departure } => {
            let _writing = state.room_locks.lock(&place.group.room).await;
            let event = state.db.departure(&place, departure, user, host).await?;
            state.rooms.lock().stop_paused();
            if event.is_some() {
                super::nomination::publish(state, &place.group.room, history::now(), false).await?;
            }
            Ok(event)
        }
        Request::Proposer { lookup } => {
            Ok(state
                .key_log
                .proposer(lookup)
                .await?
                .map(|proof| Event::Proposer {
                    proof: Box::new(proof),
                }))
        }
        Request::Challenge { room } => {
            let address = {
                let rooms = state.rooms.lock();
                let Some(c) = rooms
                    .conns
                    .get(&conn)
                    .filter(|c| c.user_id == user && c.key_device.is_some())
                else {
                    return Ok(None);
                };
                c.account.clone()
            };
            let (home, account) = if let Some((home, account)) = remote {
                if account.address != address {
                    return Ok(None);
                }
                (home, account)
            } else {
                let Some(account) = state.db.local_principal(&address, host).await? else {
                    return Ok(None);
                };
                (host.clone(), account)
            };
            let Some(next) = Pending::issue(
                host.clone(),
                home,
                account,
                room,
                Id::fresh(),
                history::now(),
            ) else {
                return Ok(None);
            };
            let challenge = next.challenge().clone();
            let mut rooms = state.rooms.lock();
            let Some(c) = rooms.conns.get_mut(&conn).filter(|c| c.user_id == user) else {
                return Ok(None);
            };
            if !c
                .binding
                .begin(next, state.config.limits.rooms_per_connection)
            {
                return Ok(None);
            }
            Ok(Some(Event::Challenge { challenge }))
        }
        Request::Bind { proof } => {
            let Some(pending) = state.rooms.lock().conns.get_mut(&conn).and_then(|c| {
                let ch = &proof.binding.challenge;
                let pending = c.binding.0.get_mut(&ch.room)?.take(ch.session)?;
                (c.user_id == user
                    && c.key_device.as_ref() == Some(&proof.binding.membership.cert.device))
                .then_some(pending)
            }) else {
                return Ok(None);
            };
            let list = match &remote {
                Some((home, who)) => remote_list(state, home, who).await,
                None => state.db.device_list(user).await?,
            };
            let Some(list) = list else { return Ok(None) };
            let Some(session) = pending.accept(*proof, &list, history::now()) else {
                return Ok(None);
            };
            let ch = &session.binding().challenge;
            if let Some((home, who)) = &remote {
                let b = session.binding();
                if b.opening.is_some() {
                    let member = hermod_proto::binding::CutoverMember {
                        room: ch.room.clone(),
                        membership: b.membership.clone(),
                        membership_key: b.membership_key,
                    };
                    if Box::pin(resolve_prior(state, &member, Some((who, &list))))
                        .await?
                        .is_none()
                    {
                        return Ok(None);
                    }
                }
                if !state
                    .db
                    .record_remote_list(home, who, &list, Some((user, &ch.room)))
                    .await?
                {
                    return Ok(None);
                }
                state.rooms.lock().stop_paused();
            }
            let answer = Event::Bound {
                session: ch.session,
                expires: ch.expires,
            };
            let room = ch.room.clone();
            {
                let _writing = state.room_locks.lock(&room).await;
                if state.rooms.lock().is_open(conn, &room) {
                    state.db.record_member_open(user, &session).await?;
                }
                let talking = state
                    .rooms
                    .lock()
                    .conns
                    .get(&conn)
                    .and_then(|c| c.talk.as_ref())
                    .is_some_and(|(name, _, _)| name == &room);
                let renewal = if talking {
                    state
                        .db
                        .send_permit(&room, user, Some(&session), None)
                        .await?
                } else {
                    None
                };
                let mut rooms = state.rooms.lock();
                let Some(slot) = rooms
                    .conns
                    .get_mut(&conn)
                    .filter(|c| c.user_id == user && c.account == ch.account.address)
                    .and_then(|c| c.binding.0.get_mut(&room))
                else {
                    return Ok(None);
                };
                let Some(same) = slot.install(session, history::now()) else {
                    return Ok(None);
                };
                // Never revive an ended stream or carry it across a change
                // of admission, list, membership key or authorization.
                if let Some(live) = rooms.rooms.get_mut(&room)
                    && live.talker.as_ref().is_some_and(|(id, _, _)| *id == conn)
                {
                    if let Some(next) = renewal.filter(|new| {
                        same && live.permit.as_ref().is_some_and(|old| new.continues(old))
                    }) {
                        live.permit = Some(next);
                    } else {
                        live.recording = None;
                        rooms.talk_end(conn, Some(super::PAUSED));
                    }
                }
            }
            crate::handoffs::deliver(state, &room).await?;
            Ok(Some(answer))
        }
        Request::LeaveInfo { position, cursor } => {
            let Some(session) = session else {
                return Ok(None);
            };
            state.db.leave_info(user, &session, &position, cursor).await
        }
        Request::Ownership { candidate, offer } => {
            let Some(session) = session else {
                return Ok(None);
            };
            Box::pin(
                state
                    .db
                    .owner_view(user, &session, candidate.as_deref(), offer),
            )
            .await
        }
        Request::RestartState { .. }
        | Request::Succession { .. }
        | Request::RetiredHandshake { .. }
        | Request::RestartInvitation { .. }
        | Request::RestartFollow { .. }
        | Request::RestartProof { .. }
        | Request::RestartKey { .. }
        | Request::NextRestartKey { .. }
        | Request::RestartReview { .. }
        | Request::RestartResult { .. }
        | Request::ApproveRestart { .. }
        | Request::Replay { .. }
        | Request::Snapshot { .. }
        | Request::Admissions { .. }
        | Request::AdmissionProof { .. }
        | Request::Fetch { .. } => {
            let Some(session) = session else {
                return Ok(None);
            };
            let room = &session.binding().challenge.room;
            let _writing = state.room_locks.lock(room).await;
            // The old private room is gone on reconnect. These requests
            // require a current binding and delivery rechecks the exact
            // predecessor, continuing place, directory and exclusions.
            let recovering = matches!(
                &ask,
                Request::RestartFollow { .. }
                    | Request::Succession { .. }
                    | Request::RetiredHandshake { .. }
                    | Request::RestartInvitation { .. }
                    | Request::RestartProof { .. }
                    | Request::RestartKey { .. }
            ) || matches!(&ask, Request::Fetch {manifest, ..}
                    if manifest.object == hermod_proto::objects::Object::RestartEvidence
                        && manifest.scope.operation == hermod_proto::binding::Operation::StartOver
                        && manifest.scope.base == 0);
            if !recovering && !state.rooms.lock().is_open(conn, room) {
                return Ok(None);
            }
            if matches!(
                &ask,
                Request::RestartState { .. }
                    | Request::Succession { .. }
                    | Request::RetiredHandshake { .. }
                    | Request::RestartInvitation { .. }
                    | Request::RestartFollow { .. }
                    | Request::RestartProof { .. }
                    | Request::RestartKey { .. }
                    | Request::NextRestartKey { .. }
                    | Request::RestartReview { .. }
                    | Request::ApproveRestart { .. }
                    | Request::RestartResult { .. }
            ) || matches!(&ask, Request::Fetch{manifest,..} if manifest.scope.operation==hermod_proto::binding::Operation::StartOver && (manifest.scope.base>0 || manifest.object==hermod_proto::objects::Object::RestartEvidence))
            {
                return Box::pin(state.restart_state(user, &session, &ask)).await;
            }
            state.db.group_snapshot(user, &session, &ask).await
        }
        Request::SnapshotFailed {
            ref position,
            snapshot,
            ..
        } => {
            let room = &position.group.room;
            let _writing = state.room_locks.lock(room).await;
            let Some(session) = session else {
                return Ok(None);
            };
            let Some(event) = state
                .db
                .report_snapshot(user, &session, position, snapshot)
                .await?
            else {
                return Ok(None);
            };
            let candidates = {
                let rooms = state.rooms.lock();
                rooms
                    .conns
                    .iter()
                    .filter_map(|(&id, c)| {
                        let peer = c.binding.session(room)?;
                        (id != conn
                            && rooms.is_open(id, room)
                            && peer.binding().challenge.room == *room)
                            .then_some((id, c.user_id, peer))
                    })
                    .collect::<Vec<_>>()
            };
            for (id, account, peer) in candidates {
                if state.db.can_refresh(account, &peer, position).await? {
                    let rooms = state.rooms.lock();
                    if rooms
                        .conns
                        .get(&id)
                        .and_then(|c| c.binding.session(room))
                        .is_some_and(|s| Arc::ptr_eq(&s, &peer))
                    {
                        rooms.send(
                            id,
                            &hermod_proto::RoomEvent::Group {
                                hub: None,
                                answer: Box::new(event.clone()),
                            },
                        );
                    }
                }
            }
            let request = hermod_proto::record::Digest::of(
                "failed group snapshot",
                &[&serde_json::to_vec(&ask)?],
            );
            Ok(Some(Event::Received { request }))
        }
        Request::CutoverMember { member } => {
            let Some(session) = session else {
                return Ok(None);
            };
            if !state.rooms.lock().is_open(conn, &member.room)
                || !Box::pin(state.db.resolving(user, &session, &member)).await?
            {
                return Ok(None);
            }
            let Some(account) = Box::pin(resolve_prior(state, &member, None)).await? else {
                return Ok(None);
            };
            // A directory request can outlast the login or the frozen group.
            if !state.rooms.lock().is_open(conn, &member.room)
                || !Box::pin(state.db.resolving(user, &session, &member)).await?
            {
                return Ok(None);
            }
            Ok(Some(Event::CutoverAccount {
                request: member.reference(),
                account,
            }))
        }
        Request::State { room } => {
            let _writing = state.room_locks.lock(&room).await;
            if !state.rooms.lock().is_open(conn, &room) {
                return Ok(None);
            }
            let Some(session) = session.filter(|s| s.binding().challenge.room == room) else {
                return Ok(None);
            };
            let answer = state.group_state(user, &session).await?;
            if matches!(answer, Some(Event::State { .. } | Event::Evidence { .. }))
                && let Some(epoch) = state.db.acknowledge_place(user, &session).await?
            {
                let mut rooms = state.rooms.lock();
                if let Some(s) = rooms
                    .conns
                    .get_mut(&conn)
                    .and_then(|c| c.binding.0.get_mut(&room))
                    && s.current.as_ref().is_some_and(|p| Arc::ptr_eq(p, &session))
                    && s.watch.is_none()
                {
                    let ch = &session.binding().challenge;
                    s.watch = Some(Watch {
                        hub: ch.hub.clone(),
                        home: ch.home.clone(),
                        account: ch.account.clone(),
                        epoch,
                        announced: None,
                    });
                }
            }
            Ok(answer)
        }
        Request::Status {
            attempt,
            submission,
        } => {
            let Some(session) = session else {
                return Ok(None);
            };
            state
                .db
                .group_status(user, &session, &attempt, submission)
                .await
        }
        Request::StageRestart {
            previous,
            signed,
            mutation,
        } => {
            let Some(destination) = session else {
                return Ok(None);
            };
            let prior = state
                .rooms
                .lock()
                .conns
                .get(&conn)
                .filter(|c| c.user_id == user)
                .and_then(|c| {
                    let s = c.binding.select(previous)?;
                    c.rooms
                        .contains_key(&s.binding().challenge.room)
                        .then_some(s)
                });
            let Some(prior) = prior else { return Ok(None) };
            let Some((scope, commit)) =
                Box::pin(state.stage_restart(user, &prior, &destination, &signed, &mutation))
                    .await?
            else {
                return Ok(None);
            };
            let staged = Staged {
                previous,
                destination: destination.binding().challenge.session,
                scope,
                commit,
                submission: mutation.digest(),
            };
            let accepted = state
                .rooms
                .lock()
                .conns
                .get_mut(&conn)
                .filter(|c| c.user_id == user)
                .is_some_and(|c| c.binding.store_stage(staged));
            Ok(accepted.then(|| Event::Received {
                request: signed.digest(),
            }))
        }
        Request::Upload { part } => {
            let room = &part.manifest.scope.group.room;
            let _writing = state.room_locks.lock(room).await;
            let Some(session) = session else {
                return Ok(None);
            };
            {
                let rooms = state.rooms.lock();
                let allowed = if part.manifest.scope.operation
                    == hermod_proto::binding::Operation::StartOver
                {
                    rooms
                        .conns
                        .get(&conn)
                        .filter(|c| c.user_id == user)
                        .and_then(|c| c.binding.staged(&session))
                        .is_some_and(|s| s.commit.objects.contains(&part.manifest))
                        || rooms
                            .pending_key(conn, room)
                            .is_some_and(|key| hermod_proto::RoomKind::Public.matches(&key, room))
                } else {
                    rooms.is_open(conn, room)
                };
                if !allowed {
                    return Ok(None);
                }
            }
            state.db.stage_part(user, &session, part).await
        }
        Request::Submit { mutation } => {
            let Some(session) = session else {
                return Ok(None);
            };
            if mutation.attempt.operation == hermod_proto::binding::Operation::StartOver {
                let room = &session.binding().challenge.room;
                let auth = {
                    let rooms = state.rooms.lock();
                    rooms
                        .conns
                        .get(&conn)
                        .filter(|c| c.user_id == user)
                        .and_then(|c| c.binding.staged(&session))
                        .filter(|s| {
                            s.submission == mutation.digest()
                                && s.commit.attempt == mutation.attempt
                        })
                        .map(|s| s.scope.auth().to_vec())
                        .or_else(|| {
                            rooms
                                .pending_key(conn, room)
                                .filter(|key| hermod_proto::RoomKind::Public.matches(key, room))
                        })
                };
                let Some(auth) = auth else {
                    return Ok(None);
                };
                return state.restart_submit(user, &session, &mutation, &auth).await;
            }
            let _writing = state
                .room_locks
                .lock(&session.binding().challenge.room)
                .await;
            if mutation.attempt.operation == hermod_proto::binding::Operation::Control {
                // Ownership changes recheck the MLS tree and the closure
                // chain. Keep their nested reads off the common dispatch stack.
                let event = Box::pin(state.db.owner_submit(user, &session, &mutation)).await?;
                if matches!(event, Some(Event::Received { request }) if request==mutation.digest())
                {
                    state.rooms.lock().stop_paused();
                    let room = &session.binding().challenge.room;
                    crate::db::deliver_notices(state, state.db.new_offer(&mutation).await?);
                    crate::db::deliver_notices(state, state.db.room_notices(room).await?);
                    if let Some((_, Some(current))) = state.db.channel_by_room(room).await? {
                        super::channel_changed(state, room, current);
                    }
                }
                return Ok(event);
            }
            let room = &session.binding().challenge.room;
            let Some(auth) = state.rooms.lock().pending_key(conn, room) else {
                return Ok(None);
            };
            let proposer = state.key_log.current_proposer().await?;
            let event = state
                .db
                .group_submit(user, &session, &mutation, &auth, &proposer)
                .await?;
            state.rooms.lock().stop_paused();
            if matches!(&event,Some(Event::Status{status}) if status.outcome==hermod_proto::proposed::Outcome::Accepted)
            {
                if mutation.attempt.operation == hermod_proto::binding::Operation::Renew {
                    crate::dues::assign(state, room, std::time::Instant::now()).await?;
                }
                if mutation.attempt.operation == hermod_proto::binding::Operation::Remove {
                    crate::db::deliver_notices(state, state.db.room_notices(room).await?);
                }
                super::nomination::publish(state, room, history::now(), false).await?;
            }
            Ok(event)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config,
        db::Db,
        hub::{SendBudget, out_queue},
        rooms::Sink,
    };
    use hermod_e2ee::{AccountSecret, Device, RoomKey};
    use hermod_proto::keys::DeviceEntry;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_listed_sibling_cannot_answer_for_the_login_and_leaving_ends_the_binding()
    -> anyhow::Result<()> {
        let host = "example.org";
        let address = "kim@example.org";
        let state = AppState::open(
            Arc::new(Config {
                domain: host.into(),
                limits: crate::config::LimitsSection {
                    rooms_per_connection: 2,
                    ..Default::default()
                },
                ..Default::default()
            }),
            Db::open_in_memory().await?,
            false,
        )
        .await?;
        let db = &state.db;
        let user = db.create_user("Kim", "a password").await?.id;
        let secret = AccountSecret::generate();
        db.set_identity(user, &secret.identity_info()).await?;
        let account = db.local_principal(address, host).await?.unwrap();
        let mut phone = Device::open(None).await?;
        let mut other = Device::open(None).await?;
        for d in [&mut phone, &mut other] {
            d.bind(address).await?;
            d.set_secret(secret.clone()).await?;
            assert!(db.register_device(d.id(), user, None, false).await?);
        }
        let list = secret.sign_device_list(
            address,
            1,
            [&phone, &other]
                .into_iter()
                .map(|d| DeviceEntry {
                    device: d.id().into(),
                    key: d.device_key(),
                })
                .collect(),
        );
        assert!(db.set_device_list(user, 1, &list, 0, &[]).await?);
        let group = phone.fresh_group(&RoomKey::random(), 1)?;
        let room = &group.room;
        let (tx, _rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
        let conn = state.rooms.lock().connect(
            Sink::Device(tx),
            address.into(),
            user,
            Some(phone.id().into()),
        );
        state
            .rooms
            .lock()
            .open(conn, room, vec![], None, 10)
            .unwrap();
        let ask = |action| control(&state, conn, user, None, action);
        for d in [&other, &phone] {
            let Some(Event::Challenge { challenge }) =
                ask(Request::Challenge { room: room.clone() }).await?
            else {
                panic!("missing challenge")
            };
            let proof = d
                .enroll(&account, &group)?
                .proof(d, host, &challenge, &list)?;
            let binding = Request::Bind {
                proof: Box::new(proof),
            };
            assert_eq!(
                matches!(ask(binding.clone()).await?, Some(Event::Bound { .. })),
                d.id() == phone.id()
            );
            assert!(ask(binding).await?.is_none());
        }
        let session = state.rooms.lock().conns[&conn]
            .binding
            .session(room)
            .unwrap();
        let first = session.binding().challenge.session;
        let next = RoomKey::random();
        let other_room = next.id();
        let slot = phone.enroll(&account, &phone.fresh_group(&next, 1)?)?;
        let Some(Event::Challenge { challenge }) = ask(Request::Challenge {
            room: other_room.clone(),
        })
        .await?
        else {
            panic!()
        };
        assert!(
            state.rooms.lock().conns[&conn]
                .binding
                .session(room)
                .is_some()
        );
        let proof = slot.proof(&phone, host, &challenge, &list)?;
        let Some(Event::Bound {
            session: second, ..
        }) = ask(Request::Bind {
            proof: Box::new(proof),
        })
        .await?
        else {
            panic!()
        };
        assert_ne!(first, second);
        assert!(
            ask(Request::Challenge {
                room: RoomKey::random().id()
            })
            .await?
            .is_none()
        );
        {
            let rooms = state.rooms.lock();
            let proofs = &rooms.conns[&conn].binding;
            assert!(proofs.select(first).is_some());
            assert!(proofs.select(second).is_some());
        }
        let state_request = || Request::State { room: room.clone() };
        assert!(ask(state_request()).await?.is_none());
        assert!(
            control(&state, conn, user, Some(second), state_request())
                .await?
                .is_none()
        );
        assert!(
            control(
                &state,
                conn,
                user,
                Some(first),
                Request::Challenge { room: room.clone() }
            )
            .await?
            .is_none()
        );
        assert!(matches!(
            control(&state, conn, user, Some(first), state_request()).await?,
            Some(Event::Preparation { .. })
        ));
        let mut rooms = state.rooms.lock();
        rooms.leave(conn, room);
        let bindings = &rooms.conns[&conn].binding;
        assert!(bindings.select(first).is_none());
        assert!(bindings.session(room).is_none());
        assert!(bindings.select(second).is_some());
        assert!(bindings.session(&other_room).is_some());
        Ok(())
    }
}
