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
            let Some((user, session)) = state.rooms.lock().bound_user(conn, room) else {
                continue;
            };
            let Some(permit) = state
                .db
                .send_permit(room, user, session.as_deref(), None)
                .await?
            else {
                continue;
            };
            if permit.admission() != answer.admission.as_ref() {
                continue;
            }
            let given = {
                let rooms = state.rooms.lock();
                rooms.is_open(conn, room)
                    && permit
                        .send(|| {
                            for p in &answer.parts {
                                rooms.send(
                                    conn,
                                    &RoomEvent::HistoryBundle {
                                        room: room.to_string(),
                                        due: p.due,
                                        part: p.part,
                                        parts: p.parts,
                                        data: p.data.clone(),
                                    },
                                );
                            }
                        })
                        .is_some()
            };
            if given {
                state.db.bundles_handed(room, answer.due).await?;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use crate::dues::{CARRY, retry};
    use crate::hub::{OutRx, Outbound, SendBudget, out_queue};
    use crate::rooms::Sink;
    use hermod_proto::{Retention, ServerMessage};

    async fn state(db: Db) -> AppState {
        let config = crate::Config {
            domain: "example.org".into(),
            ..crate::Config::default()
        };
        AppState::open(std::sync::Arc::new(config), db, false)
            .await
            .unwrap()
    }

    /// A connection of `account` with room `r` open, and what it is sent.
    fn connect(state: &AppState, account: &str) -> (RoomConnId, OutRx) {
        let (tx, rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
        let mut rooms = state.rooms.lock();
        let conn = rooms.connect(Sink::Device(tx), account.into(), 1, None);
        rooms.open(conn, "r", vec![1], None, 10).unwrap();
        rooms.set_retention("r", Retention::ANY, true);
        (conn, rx)
    }

    /// The events a connection was sent, as they came.
    fn events(rx: &mut OutRx) -> Vec<RoomEvent> {
        let mut out = Vec::new();
        while let Some(Outbound::Text(text)) = rx.try_next() {
            if let Ok(ServerMessage::Room { event }) = ServerMessage::from_json(&text) {
                out.push(event);
            }
        }
        out
    }

    /// The history dues a connection was asked to carry.
    fn asked(rx: &mut OutRx) -> Vec<u64> {
        events(rx)
            .into_iter()
            .filter_map(|e| match e {
                RoomEvent::Due {
                    id,
                    carry: true,
                    due: Due::History { .. },
                    ..
                } => Some(id),
                _ => None,
            })
            .collect()
    }

    /// The bundle parts a connection was given, as (due, part, data).
    fn bundles(rx: &mut OutRx) -> Vec<(u64, u32, Vec<u8>)> {
        events(rx)
            .into_iter()
            .filter_map(|e| match e {
                RoomEvent::HistoryBundle {
                    due, part, data, ..
                } => Some((due, part, data)),
                _ => None,
            })
            .collect()
    }

    fn key(n: u8) -> SignedHandoffKey {
        SignedHandoffKey {
            room: "r".into(),
            group: vec![1; 16],
            epoch: 3,
            address: "Kim@example.org".into(),
            device: "0123456789abcdef".into(),
            key: vec![n; 32],
            at: 1,
            signature: vec![0; 64],
        }
    }

    /// A joiner's hand-off goes to one connection at a time, never the
    /// joiner's own, and to another after the first takes too long; a
    /// part from one no longer asked is refused; the first whole set
    /// goes to the joiner and is dropped. History is handed once, and
    /// once more, by someone else, after keys that opened nothing.
    #[tokio::test]
    async fn a_hand_off_goes_to_one_carrier_then_another() {
        let state = state(Db::open_in_memory().await.unwrap()).await;
        let (kim, mut kim_rx) = connect(&state, "kim@example.org");
        let (bo, mut bo_rx) = connect(&state, "bo@example.org");
        let (sam, mut sam_rx) = connect(&state, "sam@example.org");
        key_came(&state, kim, 1, "r", key(1))
            .await
            .unwrap()
            .unwrap();
        assert!(asked(&mut kim_rx).is_empty(), "not the joiner's own");
        let due = asked(&mut bo_rx)[0];
        assert!(asked(&mut sam_rx).is_empty());
        retry(&state, Instant::now() + CARRY).await.unwrap();
        assert_eq!(asked(&mut sam_rx), [due]);
        assert!(asked(&mut kim_rx).is_empty());
        // Bo, no longer asked, is too late.
        assert!(
            bundle(&state, bo, "r", due, 0, 1, b"late")
                .await
                .unwrap()
                .is_err()
        );
        bundle(&state, sam, "r", due, 1, 2, b"two")
            .await
            .unwrap()
            .unwrap();
        assert!(
            bundles(&mut kim_rx).is_empty(),
            "not before the set is whole"
        );
        bundle(&state, sam, "r", due, 0, 2, b"one")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            bundles(&mut kim_rx),
            [(due, 0, b"one".to_vec()), (due, 1, b"two".to_vec())]
        );
        assert!(bundles(&mut bo_rx).is_empty());
        assert!(state.db.dues("r").await.unwrap().is_empty());
        assert!(state.db.waiting_bundles("r").await.unwrap().is_empty());

        // Once is enough...
        let again = key_came(&state, kim, 1, "r", key(2)).await.unwrap();
        assert_eq!(again, Err("History was handed to this device already."));
        // ...unless the keys opened nothing: then once more, by another.
        assert!(
            bad(&state, bo, "r", due).await.unwrap().is_err(),
            "not Bo's"
        );
        bad(&state, kim, "r", due).await.unwrap().unwrap();
        key_came(&state, kim, 1, "r", key(3))
            .await
            .unwrap()
            .unwrap();
        assert!(asked(&mut sam_rx).is_empty());
        let second = asked(&mut bo_rx)[0];
        assert_ne!(second, due);
        bundle(&state, bo, "r", second, 0, 1, b"x")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bundles(&mut kim_rx), [(second, 0, b"x".to_vec())]);
        bad(&state, kim, "r", second).await.unwrap().unwrap_err();
        let third = key_came(&state, kim, 1, "r", key(4)).await.unwrap();
        assert_eq!(third, Err("History was handed to this device already."));
    }

    /// A bundle whose joiner is away waits for it, and goes when it opens
    /// the room; one that waited a week is dropped. A key for another
    /// account is refused.
    #[tokio::test]
    async fn a_bundle_waits_for_its_joiner_a_week() {
        let state = state(Db::open_in_memory().await.unwrap()).await;
        let (kim, _) = connect(&state, "kim@example.org");
        let (bo, mut bo_rx) = connect(&state, "bo@example.org");
        let mut other = key(1);
        other.address = "bo@example.org".into();
        let refused = key_came(&state, kim, 1, "r", other).await.unwrap();
        assert_eq!(
            refused,
            Err("That hand-off key is not for this device here.")
        );
        key_came(&state, kim, 1, "r", key(1))
            .await
            .unwrap()
            .unwrap();
        let due = asked(&mut bo_rx)[0];
        state.rooms.lock().disconnect(kim);
        bundle(&state, bo, "r", due, 0, 1, b"kept")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state.db.waiting_bundles("r").await.unwrap().len(), 1);

        // Kim comes back and has it.
        let (_kim, mut kim_rx) = connect(&state, "kim@example.org");
        deliver(&state, "r").await.unwrap();
        assert_eq!(bundles(&mut kim_rx), [(due, 0, b"kept".to_vec())]);
        assert!(state.db.waiting_bundles("r").await.unwrap().is_empty());

        // Another wait, past a week.
        let (sam, _) = connect(&state, "sam@example.org");
        let mut sams = key(5);
        sams.address = "sam@example.org".into();
        key_came(&state, sam, 1, "r", sams).await.unwrap().unwrap();
        let due = asked(&mut bo_rx)[0];
        state.rooms.lock().disconnect(sam);
        bundle(&state, bo, "r", due, 0, 1, b"old")
            .await
            .unwrap()
            .unwrap();
        state.db.sweep_handoffs(history::now() + 1).await.unwrap();
        assert!(state.db.waiting_bundles("r").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn handing_one_reply_to_an_account_keeps_the_other_devices_reply() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let permit = db.send_permit("r", 1, None, None).await?.unwrap();
        let mut ids = Vec::new();
        for n in [1, 2] {
            let mut k = key(n);
            k.device = format!("{n:016x}");
            let due = Due::History {
                address: k.address.clone(),
                device: k.device.clone(),
                epoch: k.epoch,
                key: Box::new(k),
                keep: Retention::ANY,
            };
            let id = db
                .request_history("r", &due, &permit, history::now())
                .await?
                .unwrap();
            ids.push(id);
            assert!(
                db.add_bundle_part("r", id, "kim@example.org", 1, 0, 1, &[n], history::now())
                    .await?
            );
        }
        assert!(db.dues("r").await?.is_empty());
        assert_eq!(db.waiting_bundles("r").await?.len(), 2);
        db.bundles_handed("r", ids[0]).await?;
        let other = db.waiting_bundles("r").await?;
        assert_eq!(other.len(), 1);
        assert_eq!(other[0].due, ids[1]);
        assert_eq!(other[0].parts[0].data, [2]);
        Ok(())
    }
}
