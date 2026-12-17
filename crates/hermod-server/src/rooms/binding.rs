//! Local end of the room challenge. A fresh nonce and the verified
//! membership key are bound to this exact authenticated connection.

use super::{AppState, RoomConnId, history};
use hermod_proto::{
    binding::{Id, Pending, Session},
    wire::{Event, Request},
};
use std::sync::Arc;

use std::collections::HashMap;

struct Bound {
    current: Arc<Session>,
    confirmed: bool,
}

#[derive(Default)]
pub(super) struct Binding {
    pending: HashMap<String, Pending>,
    active: HashMap<String, Bound>,
}

impl Binding {
    fn begin(&mut self, pending: Pending) -> bool {
        let at = history::now();
        self.active
            .retain(|_, s| s.current.binding().challenge.expires > at);
        self.pending.retain(|_, p| p.challenge().expires > at);
        let room = pending.challenge().room.clone();
        self.forget(&room);
        if self.active.len() + self.pending.len() >= super::MAX_OPEN_ROOMS {
            return false;
        }
        self.pending.insert(room, pending);
        true
    }
    pub(super) fn session(&self, room: &str) -> Option<Arc<Session>> {
        let s = &self.active.get(room)?.current;
        (s.binding().challenge.expires > history::now()).then(|| s.clone())
    }
    fn select(&self, id: Id) -> Option<Arc<Session>> {
        let at = history::now();
        self.active.values().find_map(|s| {
            let ch = &s.current.binding().challenge;
            (ch.session == id && ch.expires > at).then(|| s.current.clone())
        })
    }
    pub(super) fn confirmed(&self, room: &str) -> bool {
        self.active.get(room).is_some_and(|s| s.confirmed)
    }
    pub(super) fn forget(&mut self, room: &str) {
        self.pending.remove(room);
        self.active.remove(room);
    }
}

pub(crate) async fn control(
    state: &AppState,
    conn: RoomConnId,
    user: i64,
    selector: Option<Id>,
    ask: Request,
) -> anyhow::Result<Option<Event>> {
    if user <= 0 || ask.needs_session() != selector.is_some() {
        return Ok(None);
    }
    let host = &state.config.domain;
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
        Request::ContactIdentity { address } => state.db.contact_identity(&address, host).await,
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
            if !state.rooms.lock().is_open(conn, room) || !state.throttle.commit(user) {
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
            let Some(account) = state.db.local_principal(&address, host).await? else {
                return Ok(None);
            };
            let Some(next) = Pending::issue(
                host.clone(),
                host.clone(),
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
            if !c.binding.begin(next) {
                return Ok(None);
            }
            Ok(Some(Event::Challenge { challenge }))
        }
        Request::Bind { proof } => {
            let Some(pending) = state.rooms.lock().conns.get_mut(&conn).and_then(|c| {
                let pending = c.binding.pending.remove(&proof.binding.challenge.room)?;
                (c.user_id == user
                    && c.key_device.as_ref() == Some(&proof.binding.membership.cert.device))
                .then_some(pending)
            }) else {
                return Ok(None);
            };
            let Some(list) = state.db.device_list(user).await? else {
                return Ok(None);
            };
            let Some(session) = pending.accept(*proof, &list, history::now()) else {
                return Ok(None);
            };
            let ch = &session.binding().challenge;
            let answer = Event::Bound {
                session: ch.session,
                expires: ch.expires,
            };
            if state.rooms.lock().is_open(conn, &ch.room) {
                let _writing = state.room_locks.lock(&ch.room).await;
                state
                    .db
                    .record_member_open(user, &session, history::now())
                    .await?;
            }
            let room = ch.room.clone();
            {
                let mut rooms = state.rooms.lock();
                let Some(c) = rooms
                    .conns
                    .get_mut(&conn)
                    .filter(|c| c.user_id == user && c.account == ch.account.address)
                else {
                    return Ok(None);
                };
                c.binding.active.insert(
                    room.clone(),
                    Bound {
                        confirmed: false,
                        current: Arc::new(session),
                    },
                );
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
            state
                .db
                .owner_view(user, &session, candidate.as_deref(), offer)
                .await
        }
        Request::RestartState { .. }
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
            if !state.rooms.lock().is_open(conn, room) {
                return Ok(None);
            }
            if matches!(
                &ask,
                Request::RestartState { .. }
                    | Request::RestartFollow { .. }
                    | Request::RestartProof { .. }
                    | Request::RestartKey { .. }
                    | Request::NextRestartKey { .. }
                    | Request::RestartReview { .. }
                    | Request::ApproveRestart { .. }
                    | Request::RestartResult { .. }
            ) || matches!(&ask, Request::Fetch{manifest,..} if manifest.scope.operation==hermod_proto::binding::Operation::StartOver && (manifest.scope.base>0 || manifest.object==hermod_proto::objects::Object::RestartEvidence))
            {
                return state.restart_state(user, &session, &ask).await;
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
                && state.db.acknowledge_place(user, &session).await?
            {
                let mut rooms = state.rooms.lock();
                if let Some(s) = rooms
                    .conns
                    .get_mut(&conn)
                    .and_then(|c| c.binding.active.get_mut(&room))
                    && Arc::ptr_eq(&s.current, &session)
                {
                    s.confirmed = true;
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
        Request::Upload { part } => {
            let room = &part.manifest.scope.group.room;
            let _writing = state.room_locks.lock(room).await;
            if !state.rooms.lock().is_open(conn, room) {
                return Ok(None);
            }
            let Some(session) = session else {
                return Ok(None);
            };
            state.db.stage_part(user, &session, part).await
        }
        Request::Submit { mutation } => {
            let Some(session) = session else {
                return Ok(None);
            };
            if mutation.attempt.operation == hermod_proto::binding::Operation::StartOver {
                let room = &session.binding().challenge.room;
                let Some(auth) = state.rooms.lock().pending_key(conn, room) else {
                    return Ok(None);
                };
                return state.restart_submit(user, &session, &mutation, &auth).await;
            }
            let _writing = state
                .room_locks
                .lock(&session.binding().challenge.room)
                .await;
            if mutation.attempt.operation == hermod_proto::binding::Operation::Control {
                let event = state.db.owner_submit(user, &session, &mutation).await?;
                if matches!(event, Some(Event::Received { request }) if request==mutation.digest())
                {
                    state.rooms.lock().stop_paused();
                    let room = &session.binding().challenge.room;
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
