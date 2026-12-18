//! History handed to a device that joined a room
//! ([`hermod_proto::handoff`]). The joiner sends the key it made for
//! the hand-off (`history_key`); the server keeps it with a `history`
//! due and asks one connection at a time, never the joiner's, to carry
//! it, as it does other dues ([`crate::dues`]). The carrier sends the
//! keys it holds, sealed to that key, in parts (`history_bundle`): the
//! first whole set waits for that device in that admission for at
//! most seven days from its join. A device is
//! handed history once, and once more if it says the keys opened
//! nothing (`history_bundle_bad`), by another connection. The server
//! sees none of what is handed.

use std::time::Instant;

use hermod_proto::due::Due;
use hermod_proto::handoff::SignedHandoffKey;
use hermod_proto::{MAX_HISTORY_BUNDLE, MAX_HISTORY_PARTS, RoomEvent, account_key};

use crate::rooms::RoomConnId;
use crate::{AppState, history};

/// The joiner's device, on `conn` of account `user_id` (below zero for
/// another server's), sent the key it made to be handed `room`'s
/// history. Gives what is wrong, if anything.
pub(crate) async fn key_came(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
    room: &str,
    key: SignedHandoffKey,
) -> anyhow::Result<Result<(), &'static str>> {
    let (account, retention, keep) = {
        let rooms = state.rooms.lock();
        if !rooms.is_open(conn, room) {
            return Ok(Err("Open the conversation first."));
        }
        (
            rooms.account(conn),
            rooms.retention(room),
            rooms.keep_of(conn, room),
        )
    };
    if key.room != room
        || !hermod_proto::same_address(&key.address, &account)
        || key.key.len() != 32
        || key.group.is_empty()
        || key.group.len() > 64
        || !hermod_proto::valid_key_device(&key.device)
    {
        return Ok(Err("That hand-off key is not for this device here."));
    }
    let address = account_key(&account);
    let db = &state.db;
    let before = db.handoff(room, &address, &key.device).await?;
    if let Some(h) = &before
        && h.count > 0
        && !(h.bad && h.count < 2)
    {
        return Ok(Err("History was handed to this device already."));
    }
    // The device keeps no more than its account does, nor than the room.
    let Some(retention) = retention else {
        return Ok(Err("Open the conversation first."));
    };
    let mut keep = history::person(retention, keep.unwrap_or(retention));
    if user_id > 0 {
        keep = history::person(keep, db.keep(user_id).await?);
    }
    let session = state
        .rooms
        .lock()
        .bound_user(conn, room)
        .and_then(|(_, s)| s);
    let Some(permit) = db
        .send_permit(room, user_id, session.as_deref(), None)
        .await?
    else {
        return Ok(Err("History is waiting for the room's keys."));
    };
    let due = Due::History {
        address: key.address.clone(),
        device: key.device.clone(),
        epoch: key.epoch,
        key: Box::new(key),
        keep,
    };
    let now = history::now();
    let Some(id) = db.request_history(room, &due, &permit, now).await? else {
        return Ok(Err("That hand-off key is not for this device here."));
    };
    {
        let mut rooms = state.rooms.lock();
        // Never the joiner itself, and after keys that opened nothing,
        // not the one that sent them.
        rooms.not_asked(room, id, conn);
        if let Some(carrier) = before.filter(|h| h.bad).and_then(|h| h.carrier) {
            rooms.not_asked(room, id, carrier);
        }
    }
    crate::dues::assign(state, room, Instant::now()).await?;
    Ok(Ok(()))
}

/// `conn`, asked to carry the hand-off of due `due` of `room`, sent part
/// `part` of `parts` of the bundle. Once its set is whole, the due is
/// done and the bundle goes to the joiner's account. Gives what is
/// wrong, if anything.
pub(crate) async fn bundle(
    state: &AppState,
    conn: RoomConnId,
    room: &str,
    due: u64,
    part: u32,
    parts: u32,
    data: &[u8],
) -> anyhow::Result<Result<(), &'static str>> {
    if parts == 0 || parts > MAX_HISTORY_PARTS || part >= parts || data.len() > MAX_HISTORY_BUNDLE {
        return Ok(Err("That history bundle is too big."));
    }
    if !state.rooms.lock().is_carrying(room, conn, due) {
        return Ok(Err("No history is due here."));
    }
    let address = state
        .db
        .dues(room)
        .await?
        .into_iter()
        .find_map(|(id, d)| match d {
            Due::History { address, .. } if id == due => Some(account_key(&address)),
            _ => None,
        });
    let Some(address) = address else {
        return Ok(Err("No history is due here."));
    };
    let complete = state
        .db
        .add_bundle_part(room, due, &address, conn, part, parts, data, history::now())
        .await?;
    if complete {
        state.rooms.lock().carried(room, conn);
        crate::dues::assign(state, room, Instant::now()).await?;
        deliver(state, room).await?;
    }
    Ok(Ok(()))
}

/// The account on `conn` says the bundle of due `due` of `room` opened
/// nothing: its device may send a new key, once, and another
/// connection is asked. Gives what is wrong, if anything.
pub(crate) async fn bad(
    state: &AppState,
    conn: RoomConnId,
    room: &str,
    due: u64,
) -> anyhow::Result<Result<(), &'static str>> {
    let address = {
        let rooms = state.rooms.lock();
        if !rooms.is_open(conn, room) {
            return Ok(Err("Open the conversation first."));
        }
        account_key(&rooms.account(conn))
    };
    let Some((user, session)) = state.rooms.lock().bound_user(conn, room) else {
        return Ok(Err("Open the conversation first."));
    };
    let Some(permit) = state
        .db
        .send_permit(room, user, session.as_deref(), None)
        .await?
    else {
        return Ok(Err("History is waiting for the room's keys."));
    };
    if state
        .db
        .bundle_was_bad(room, &address, due, &permit)
        .await?
    {
        Ok(Ok(()))
    } else {
        Ok(Err("No history was handed here."))
    }
}

/// Each waiting answer goes only to its own bound joiner. An account's
/// other devices have separate requests even when they join together.
pub(crate) async fn deliver(state: &AppState, room: &str) -> anyhow::Result<()> {
    for answer in state.db.waiting_bundles(room).await? {
        let conns = state
            .rooms
            .lock()
            .conns_of_account_in(room, &answer.address);
        for conn in conns {
            let Some((user, Some(session))) = state.rooms.lock().bound_user(conn, room) else {
                continue;
            };
            let Some(permit) = state
                .db
                .send_permit(room, user, Some(&session), None)
                .await?
            else {
                continue;
            };
            if permit.admission() != &answer.admission {
                continue;
            }
            let given = {
                let rooms = state.rooms.lock();
                rooms.is_open(conn, room)
                    && rooms.bound_user(conn, room).is_some_and(|(_, current)| {
                        current.is_some_and(|s| std::sync::Arc::ptr_eq(&s, &session))
                    })
                    && permit
                        .send(|| {
                            answer.parts.iter().all(|p| {
                                rooms.try_send(
                                    conn,
                                    &RoomEvent::HistoryBundle {
                                        room: room.to_string(),
                                        due: p.due,
                                        part: p.part,
                                        parts: p.parts,
                                        data: p.data.clone(),
                                    },
                                )
                            })
                        })
                        .unwrap_or(false)
            };
            if given {
                state.db.bundles_handed(room, answer.due).await?;
                break;
            }
        }
    }
    Ok(())
}
