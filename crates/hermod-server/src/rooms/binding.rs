//! Local end of the room challenge. A fresh nonce and the verified
//! membership key are bound to this exact authenticated connection.

use super::{AppState, RoomConnId, history};
use hermod_proto::{
    binding::{Id, Pending, Session},
    wire::{Event, Request},
};
use std::sync::Arc;

#[derive(Default)]
pub(super) struct Binding {
    pending: Option<Pending>,
    current: Option<Arc<Session>>,
}

pub(super) async fn control(
    state: &AppState,
    conn: RoomConnId,
    user: i64,
    ask: Request,
) -> anyhow::Result<Option<Event>> {
    if user <= 0 {
        return Ok(None);
    }
    let host = &state.config.domain;
    match ask {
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
            let address = state.rooms.lock().account(conn);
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
            c.binding = Binding {
                pending: Some(next),
                current: None,
            };
            Ok(Some(Event::Challenge { challenge }))
        }
        Request::Bind { proof } => {
            let Some(pending) = state
                .rooms
                .lock()
                .conns
                .get_mut(&conn)
                .and_then(|c| c.binding.pending.take())
            else {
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
            let mut rooms = state.rooms.lock();
            let Some(c) = rooms
                .conns
                .get_mut(&conn)
                .filter(|c| c.user_id == user && c.account == ch.account.address)
            else {
                return Ok(None);
            };
            c.binding.current = Some(Arc::new(session));
            Ok(Some(answer))
        }
        Request::Ownership { candidate, offer } => {
            let session = state
                .rooms
                .lock()
                .conns
                .get(&conn)
                .and_then(|c| c.binding.current.clone());
            let Some(session) = session else {
                return Ok(None);
            };
            state
                .db
                .owner_view(user, &session, candidate.as_deref(), offer)
                .await
        }
        Request::Upload { part } => {
            let room = &part.manifest.scope.group.room;
            let _writing = state.room_locks.lock(room).await;
            let session = {
                let rooms = state.rooms.lock();
                if !rooms.is_open(conn, room) {
                    return Ok(None);
                }
                rooms
                    .conns
                    .get(&conn)
                    .and_then(|c| c.binding.current.clone())
            };
            let Some(session) = session else {
                return Ok(None);
            };
            state.db.stage_part(user, &session, part).await
        }
        Request::Submit { mutation } => {
            let session = state
                .rooms
                .lock()
                .conns
                .get(&conn)
                .and_then(|c| c.binding.current.clone());
            let Some(session) = session else {
                return Ok(None);
            };
            let _writing = state
                .room_locks
                .lock(&session.binding().challenge.room)
                .await;
            state.db.owner_submit(user, &session, &mutation).await
        }
        _ => Ok(None),
    }
}
