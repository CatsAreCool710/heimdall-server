//! Hand-off and carrier selection on device-bound room connections.
use super::super::nominations::{connect, events};
use super::*;
use crate::{
    dues::{CARRY, raise, retry},
    handoffs::{bad, bundle, deliver, key_came},
    history,
    hub::OutRx,
};
use hermod_e2ee::admission::{Gate, Review};
use hermod_proto::{Retention, RoomEvent, due::Due};
use std::time::Instant;

async fn admit(server: &AppState, room: &RoomKey, member: &mut Member) -> anyhow::Result<()> {
    let db = &server.db;
    let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let keys = crate::federation::keys::published(db, history::now()).await?;
    let base = Base {
        at: &live.at,
        previous: Some((&live.signed, &live.head)),
        occupied: &live.places,
        channel: &live.head.channel,
        installed: Some(&live.key),
    };
    let info: Vec<u8> = sqlx::query_scalar("SELECT sealed_info FROM public_heads WHERE room=?")
        .bind(room.id())
        .fetch_one(&db.pool)
        .await?;
    let state = member.state(server).await?;
    let join = member.device.join_group(
        room,
        &base,
        &member.slot,
        Join {
            snapshot: Snapshot {
                info: &info,
                tree: &live.observer.tree()?,
            },
            note: b"",
            origin: &keys[0].origin(HOST),
            state: &state,
        },
    )?;
    member.commit(db, room, &live.key, &join).await?;
    ready(server, room, member).await
}

async fn ready(server: &AppState, room: &RoomKey, member: &mut Member) -> anyhow::Result<()> {
    let db = &server.db;
    let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let keys = crate::federation::keys::published(db, history::now()).await?;
    let base = Base {
        at: &live.at,
        previous: Some((&live.signed, &live.head)),
        occupied: &live.places,
        channel: &live.head.channel,
        installed: Some(&live.key),
    };
    let state = member.state(server).await?;
    member
        .device
        .synchronize(&base, &keys[0].origin(HOST), &state, |_, _| false)?;
    let mut lists = Vec::new();
    for place in &live.places {
        let user = db
            .find_user(place.account.address.split_once('@').unwrap().0)
            .await?
            .unwrap();
        lists.push(db.device_list(user.id).await?.unwrap());
    }
    assert_eq!(
        member.device.review(&base, true, |p| Review::Authorized(
            &lists[live.places.iter().position(|a| a == p).unwrap()]
        ))?,
        Gate::Released
    );
    Ok(())
}

async fn three() -> anyhow::Result<(AppState, RoomKey, Member, Member, Member)> {
    let (server, room, kim, mut bo, place) = joined_public("bo").await?;
    ready(&server, &room, &mut bo).await?;
    let mut sam = Member::new(&server.db, &place.group, "sam").await?;
    admit(&server, &room, &mut sam).await?;
    server
        .rooms
        .lock()
        .set_retention(&room.id(), Retention::ANY, true);
    Ok((server, room, kim, bo, sam))
}

fn dues(rx: &mut OutRx) -> Vec<(u64, bool)> {
    events(rx)
        .into_iter()
        .filter_map(|event| match event {
            RoomEvent::Due { id, carry, .. } => Some((id, carry)),
            _ => None,
        })
        .collect()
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

/// A joiner's hand-off goes to one connection at a time, never the
/// joiner's own, and to another after the first takes too long; a
/// part from one no longer asked is refused; the first whole set
/// goes to the joiner and is dropped. History is handed once, and
/// once more, by someone else, after keys that opened nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hand_off_goes_to_one_carrier_then_another() -> anyhow::Result<()> {
    let (state, room, founder, mut joiner, third) = three().await?;
    let name = room.id();
    let r = name.as_str();
    let (bo, _, mut bo_rx) = connect(&state, &joiner, &room).await?;
    let (kim, _, mut kim_rx) = connect(&state, &founder, &room).await?;
    let (sam, _, mut sam_rx) = connect(&state, &third, &room).await?;
    key_came(
        &state,
        bo,
        joiner.user,
        r,
        joiner.device.make_handoff_key(r)?,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(asked(&mut bo_rx).is_empty(), "not the joiner's own");
    let due = asked(&mut kim_rx)[0];
    assert!(asked(&mut sam_rx).is_empty());
    retry(&state, Instant::now() + CARRY).await.unwrap();
    assert_eq!(asked(&mut sam_rx), [due]);
    assert!(asked(&mut bo_rx).is_empty());
    // Kim, no longer asked, is too late.
    assert!(
        bundle(&state, kim, r, due, 0, 1, b"late")
            .await
            .unwrap()
            .is_err()
    );
    bundle(&state, sam, r, due, 1, 2, b"two")
        .await
        .unwrap()
        .unwrap();
    assert!(
        bundles(&mut bo_rx).is_empty(),
        "not before the set is whole"
    );
    bundle(&state, sam, r, due, 0, 2, b"one")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        bundles(&mut bo_rx),
        [(due, 0, b"one".to_vec()), (due, 1, b"two".to_vec())]
    );
    assert!(bundles(&mut kim_rx).is_empty());
    assert!(state.db.dues(r).await.unwrap().is_empty());
    assert!(state.db.waiting_bundles(r).await.unwrap().is_empty());

    // Once is enough...
    let again = key_came(
        &state,
        bo,
        joiner.user,
        r,
        joiner.device.make_handoff_key(r)?,
    )
    .await
    .unwrap();
    assert_eq!(again, Err("History was handed to this device already."));
    // ...unless the keys opened nothing: then once more, by another.
    assert!(
        bad(&state, kim, r, due).await.unwrap().is_err(),
        "not Kim's"
    );
    bad(&state, bo, r, due).await.unwrap().unwrap();
    key_came(
        &state,
        bo,
        joiner.user,
        r,
        joiner.device.make_handoff_key(r)?,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(asked(&mut sam_rx).is_empty());
    let second = asked(&mut kim_rx)[0];
    assert_ne!(second, due);
    bundle(&state, kim, r, second, 0, 1, b"x")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bundles(&mut bo_rx), [(second, 0, b"x".to_vec())]);
    bad(&state, bo, r, second).await.unwrap().unwrap_err();
    let third = key_came(
        &state,
        bo,
        joiner.user,
        r,
        joiner.device.make_handoff_key(r)?,
    )
    .await
    .unwrap();
    assert_eq!(third, Err("History was handed to this device already."));
    Ok(())
}

/// A bundle whose joiner is away waits for it, and goes when it opens
/// the room; one that waited a week is dropped. A key for another
/// account is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bundle_waits_for_its_joiner_a_week() -> anyhow::Result<()> {
    let (state, room, founder, mut joiner, mut third) = three().await?;
    let name = room.id();
    let r = name.as_str();
    let (bo, _, _) = connect(&state, &joiner, &room).await?;
    let (kim, _, mut kim_rx) = connect(&state, &founder, &room).await?;
    let other = third.device.make_handoff_key(r)?;
    let refused = key_came(&state, bo, joiner.user, r, other).await.unwrap();
    assert_eq!(
        refused,
        Err("That hand-off key is not for this device here.")
    );
    key_came(
        &state,
        bo,
        joiner.user,
        r,
        joiner.device.make_handoff_key(r)?,
    )
    .await
    .unwrap()
    .unwrap();
    let due = asked(&mut kim_rx)[0];
    state.rooms.lock().disconnect(bo);
    bundle(&state, kim, r, due, 0, 1, b"kept")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.db.waiting_bundles(r).await.unwrap().len(), 1);

    // Bo comes back and has it.
    let (_bo, _, mut bo_rx) = connect(&state, &joiner, &room).await?;
    deliver(&state, r).await.unwrap();
    assert_eq!(bundles(&mut bo_rx), [(due, 0, b"kept".to_vec())]);
    assert!(state.db.waiting_bundles(r).await.unwrap().is_empty());

    // Another wait, past a week.
    let (sam, _, _) = connect(&state, &third, &room).await?;
    let sams = third.device.make_handoff_key(r)?;
    key_came(&state, sam, third.user, r, sams)
        .await
        .unwrap()
        .unwrap();
    let due = asked(&mut kim_rx)[0];
    state.rooms.lock().disconnect(sam);
    bundle(&state, kim, r, due, 0, 1, b"old")
        .await
        .unwrap()
        .unwrap();
    state.db.sweep_handoffs(history::now() + 1).await.unwrap();
    assert!(state.db.waiting_bundles(r).await.unwrap().is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handing_one_reply_to_an_account_keeps_the_other_devices_reply() -> anyhow::Result<()> {
    let (state, room, _, mut bo, place) = joined_public("bo").await?;
    let db = &state.db;
    ready(&state, &room, &mut bo).await?;
    let mut phone = another_phone(db, &bo, &place.group).await?;
    admit(&state, &room, &mut phone).await?;
    let name = room.id();
    let r = name.as_str();
    let mut ids = Vec::new();
    for (n, member) in [(1, &mut bo), (2, &mut phone)] {
        // Drop the receiver after each request. A later bind attempts
        // delivery before the server has collected the old connection.
        let (conn, _, _rx) = connect(&state, member, &room).await?;
        let (user, session) = state.rooms.lock().bound_user(conn, r).unwrap();
        let permit = db
            .send_permit(r, user, session.as_deref(), None)
            .await?
            .unwrap();
        let k = member.device.make_handoff_key(r)?;
        let address = hermod_proto::account_key(&k.address);
        let due = Due::History {
            address: k.address.clone(),
            device: k.device.clone(),
            epoch: k.epoch,
            key: Box::new(k),
            keep: Retention::ANY,
        };
        let id = db
            .request_history(r, &due, &permit, history::now())
            .await?
            .unwrap();
        ids.push(id);
        assert!(
            db.add_bundle_part(r, id, &address, 1, 0, 1, &[n], history::now())
                .await?
        );
    }
    assert!(db.dues(r).await?.is_empty());
    assert_eq!(db.waiting_bundles(r).await?.len(), 2);
    let (_, _, mut first) = connect(&state, &bo, &room).await?;
    assert_eq!(bundles(&mut first), [(ids[0], 0, vec![1])]);
    let other = db.waiting_bundles(r).await?;
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].due, ids[1]);
    assert_eq!(other[0].parts[0].data, [2]);
    let (_, _, mut second) = connect(&state, &phone, &room).await?;
    assert_eq!(bundles(&mut second), [(ids[1], 0, vec![2])]);
    assert!(bundles(&mut first).is_empty());
    assert!(db.waiting_bundles(r).await?.is_empty());
    Ok(())
}
/// While someone talks, nobody is asked to carry a due, so that no
/// commit lands in the voice message; once it ends, one is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_due_is_carried_during_a_talk() -> anyhow::Result<()> {
    use hermod_proto::moderation::{PacketLength, VoiceQuality};
    let (state, room, owner, member, _) = joined_public("bo").await?;
    let name = room.id();
    let r = name.as_str();
    let (kim, _, mut kim_rx) = connect(&state, &owner, &room).await?;
    let (_bo, _, mut bo_rx) = connect(&state, &member, &room).await?;
    assert!(
        state
            .db
            .send_permit(r, owner.user, None, None)
            .await?
            .is_none()
    );
    let limits = (VoiceQuality::High, PacketLength::default());
    let permit = state
        .db
        .send_permit(r, owner.user, Some(&owner.session), None)
        .await
        .unwrap()
        .unwrap();
    let talking = state.rooms.lock().talk_start(
        kim,
        r,
        &permit,
        Vec::new(),
        None,
        None,
        None,
        VoiceQuality::Standard,
        limits,
    );
    assert!(talking.is_some());
    let due = raise(&state, r, Due::Refresh).await.unwrap();
    retry(&state, Instant::now() + CARRY).await.unwrap();
    assert!(dues(&mut kim_rx).is_empty());
    assert!(dues(&mut bo_rx).is_empty());

    state.rooms.lock().talk_end(kim, None);
    retry(&state, Instant::now()).await.unwrap();
    assert_eq!(dues(&mut kim_rx), [(due, true)]);
    Ok(())
}
