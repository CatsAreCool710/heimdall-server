use super::*;
use crate::{db::ChannelMove, history::now};
use hermod_e2ee::admission::{Gate, Review};
use hermod_proto::{
    MoveNote,
    objects::{Assembly, Manifest, REPLAY_DAYS},
    proposed::ReplayEvidence,
};

async fn bytes(
    db: &Db,
    who: &Member,
    snapshot: Id,
    manifest: &Manifest,
) -> anyhow::Result<Vec<u8>> {
    let mut result = Assembly::new(manifest.clone(), snapshot, now())?;
    for index in 0..manifest.count {
        let request = Request::Fetch {
            manifest: manifest.clone(),
            index,
        };
        let Some(Event::Part { part }) =
            db.group_snapshot(who.user, &who.session, &request).await?
        else {
            panic!("missing move replay part")
        };
        result.put(snapshot, part, now())?;
    }
    Ok(result.finish(now())?)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_move_cannot_skip_adoption() -> anyhow::Result<()> {
    let db = Db::open_in_memory().await?;
    let room = RoomKey::for_channel("den", HOST, Reach::Local);
    let name = room.id();
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let member = Member::new(&db, &group, "kim").await?;
    let roster = NextRoster::first(&name).roster(vec![Admin {
        address: "kim@example.org".into(),
        key: member.secret.identity_key(),
        level: Level::Owner,
    }]);
    let state = ChannelState::start(&name, member.secret.sign_roster(&roster)).unwrap();
    assert!(
        db.create_channel(
            "den",
            HOST,
            &state,
            crate::db::public::operator(&db).await,
            Reach::Local
        )
        .await?
        .unwrap()
        .is_some()
    );
    assert_eq!(
        db.create_room(
            &name,
            &room.auth_key(),
            b"sealed",
            b"sealed tree",
            false,
            None
        )
        .await?,
        Ok(true)
    );
    let source = Moving {
        db: db.clone(),
        member,
        room: name.clone(),
        epoch: 0,
    };
    let dest = RoomKey::for_channel("hall", HOST, Reach::Local).id();
    assert_eq!(
        source.to(&dest, Some("hall"), false).await,
        Err("Check this device and finish updating the channel's keys before moving it.".into())
    );
    assert!(db.moved_room(&name).await?.is_none());
    assert!(db.channel_by_room(&dest).await?.is_none());
    assert!(db.channel_by_room(&name).await?.is_some());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_departure_blocks_a_move_in_the_same_epoch() -> anyhow::Result<()> {
    let (server, room, kim, bo, place) = joined_public("bo").await?;
    let db = &server.db;
    let old = room.id();
    let new = RoomKey::for_channel("lobby", HOST, Reach::Federated).id();
    let mut staff = db.channel_by_room(&old).await?.unwrap().1.unwrap();
    staff.policy = Some(kim.secret.sign_policy(&Policy {
        room: new.clone(),
        version: 1,
        roster: 1,
        ..Default::default()
    }));
    let epoch = db.room_epoch(&old).await?.unwrap();
    let signed = bo.device.depart(&place).unwrap();
    assert!(db.departure(&place, signed, bo.user, HOST).await?.is_some());
    let request = ChannelMove {
        actor: Some((kim.user, &kim.session)),
        room: &old,
        new_room: &new,
        name: Some("lobby"),
        state: &staff,
        epoch,
        data: b"sealed",
        version: 1,
        signature: &kim.secret.sign_move(&old, &new, 1),
        open: false,
        domain: HOST,
    };
    assert!(db.move_channel(&request).await?.is_err());
    assert!(db.moved_room(&old).await?.is_none());
    assert!(db.channel_by_room(&new).await?.is_none());
    let keys = crate::federation::keys::published(db, now()).await?;
    let pending = kim.state(&server).await?.open(&keys[0].key).unwrap();
    assert!(pending.held);
    assert_eq!(pending.position.epoch, epoch);
    assert_eq!(pending.proposals[0].target.place, place);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_move_retires_the_tree_but_a_final_member_can_replay_to_the_note() -> anyhow::Result<()> {
    let (server, room, mut kim, mut bo, place) = joined_public("bo").await?;
    let db = &server.db;
    let old = room.id();
    let next = RoomKey::for_channel("lobby", HOST, Reach::Federated);
    let new = next.id();
    let before = live::Live::load(&mut *db.pool.acquire().await?, &old)
        .await?
        .unwrap();
    let renew = renewal(&server, &mut kim, &room).await?;
    let at = kim.commit(db, &room, &before.key, &renew).await?;
    let current = live::Live::load(&mut *db.pool.acquire().await?, &old)
        .await?
        .unwrap();
    let active = Base {
        at: &at,
        occupied: &current.places,
        previous: Some((&current.signed, &current.head)),
        channel: &current.head.channel,
        installed: Some(&current.key),
    };
    let keys = crate::federation::keys::published(db, now()).await?;
    let signed = kim.state(&server).await?;
    kim.device
        .synchronize(&active, &keys[0].origin(HOST), &signed, |_, _| false)?;
    let kim_list = db.device_list(kim.user).await?.unwrap();
    let bo_list = db.device_list(bo.user).await?.unwrap();
    assert_eq!(
        kim.device.review(&active, true, |p| Review::Authorized(
            if p.account == place.account {
                &bo_list
            } else {
                &kim_list
            }
        ))?,
        Gate::Released
    );
    let plain = serde_json::to_vec(&MoveNote {
        key: next.to_bytes().to_vec(),
        pass: None,
    })?;
    let (epoch, data) = kim.device.seal_move(&old, &plain)?;
    assert_eq!(epoch, at.epoch);
    assert!(bo.device.open_move(&old, epoch, &data).is_none());

    let mut staff = db.channel_by_room(&old).await?.unwrap().1.unwrap();
    let rules = |banned| {
        kim.secret.sign_policy(&Policy {
            room: new.clone(),
            version: 1,
            roster: 1,
            banned,
            ..Default::default()
        })
    };
    staff.policy = Some(rules(vec![]));
    let signature = kim.secret.sign_move(&old, &new, 1);
    let request = ChannelMove {
        actor: Some((kim.user, &kim.session)),
        room: &old,
        new_room: &new,
        name: Some("lobby"),
        state: &staff,
        epoch,
        data: &data,
        version: 1,
        signature: &signature,
        open: false,
        domain: HOST,
    };
    let permit = db
        .send_permit(&old, kim.user, Some(&kim.session), Some(epoch))
        .await?
        .unwrap();
    for actor in [
        None,
        Some((bo.user, &bo.session)),
        Some((bo.user, &kim.session)),
    ] {
        assert!(
            db.move_channel(&ChannelMove { actor, ..request })
                .await?
                .is_err()
        );
    }
    assert!(
        db.move_channel(&ChannelMove {
            epoch: epoch - 1,
            ..request
        })
        .await?
        .is_err()
    );
    let mut excludes = staff.clone();
    excludes.policy = Some(rules(vec![place.account.address.clone()]));
    assert!(
        db.move_channel(&ChannelMove {
            state: &excludes,
            ..request
        })
        .await?
        .is_err()
    );
    assert!(permit.send(|| ()).is_some());
    assert_eq!(db.move_channel(&request).await?, Ok(false));
    assert!(
        matches!(db.group_status(kim.user,&kim.session,renew.attempt(),renew.submission()).await?,
        Some(Event::Status{status}) if status.outcome==Outcome::Accepted)
    );
    assert!(permit.send(|| ()).is_none());
    assert!(
        db.send_permit(&old, kim.user, Some(&kim.session), None)
            .await?
            .is_none()
    );
    for table in [
        "public_heads",
        "group_admissions",
        "group_replay",
        "group_batches",
    ] {
        let query = format!("SELECT COUNT(*) FROM {table} WHERE room=?");
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&query)
                .bind(&old)
                .fetch_one(&db.pool)
                .await?,
            0
        );
    }
    assert!(
        db.group_snapshot(
            bo.user,
            &bo.session,
            &Request::Snapshot {
                position: at.clone()
            }
        )
        .await?
        .is_none()
    );
    let Some(Event::MoveReplay { window }) = server.group_state(bo.user, &bo.session).await? else {
        panic!("no move replay")
    };
    let ask = window
        .next(&before.head.channel, &before.at, epoch)
        .unwrap();
    let stranger = Member::new(db, &at.group, "ana").await?;
    assert!(
        server
            .group_state(stranger.user, &stranger.session)
            .await?
            .is_none()
    );
    assert!(
        db.group_snapshot(stranger.user, &stranger.session, &ask)
            .await?
            .is_none()
    );
    let Some(Event::Commit { record, head }) =
        db.group_snapshot(bo.user, &bo.session, &ask).await?
    else {
        panic!("missing the final renewal")
    };
    let wire = record.fetch(Object::Commit).unwrap();
    let commit = bytes(db, &bo, window.snapshot, &wire).await?;
    let proof: ReplayEvidence =
        serde_json::from_slice(&bytes(db, &bo, window.snapshot, &record.replay).await?)?;
    let replay = Delivery {
        attempt: &record.commit.attempt,
        actor: &proof.actor,
        head: &head,
        wire: &commit,
        sealed_join: None,
        proposals: &proof.proposals,
        replacement: proof.successor.as_ref(),
    };
    let previous = Base {
        at: &before.at,
        occupied: &before.places,
        channel: &before.head.channel,
        installed: Some(&before.key),
        previous: Some((&before.signed, &before.head)),
    };
    assert_eq!(
        bo.device
            .receive_change(&room, &previous, &replay, |_, _| unreachable!())?,
        Applied::Merged
    );
    assert_eq!(bo.device.open_move(&old, epoch, &data), Some(plain));
    let part = Request::Fetch {
        manifest: wire,
        index: 0,
    };
    assert!(
        db.group_snapshot(stranger.user, &stranger.session, &part)
            .await?
            .is_none()
    );
    let other = another_phone(db, &bo, &at.group).await?;
    for who in [&bo, &other] {
        assert!(
            db.group_snapshot(who.user, &who.session, &part)
                .await?
                .is_none()
        );
    }
    assert!(
        db.group_snapshot(kim.user, &kim.session, &part)
            .await?
            .is_some()
    );
    // Expiry applies at read time even if the sweep has not arrived.
    sqlx::query("UPDATE move_changes SET accepted=? WHERE room=? AND epoch=?")
        .bind(now() - i64::try_from(REPLAY_DAYS)? * 86400)
        .bind(&old)
        .bind(i64::try_from(epoch)?)
        .execute(&db.pool)
        .await?;
    assert!(
        matches!(db.group_snapshot(kim.user,&kim.session,&ask).await?,
        Some(Event::ReplayEnd{gap:true,through,..}) if through==before.at.epoch)
    );
    assert!(
        db.group_snapshot(kim.user, &kim.session, &part)
            .await?
            .is_none()
    );
    db.retire_unopened(now() + i64::try_from(REPLAY_DAYS)? * 86400)
        .await?;
    for table in [
        "move_readers",
        "move_changes",
        "move_windows",
        "group_attempts",
    ] {
        let query = format!("SELECT COUNT(*) FROM {table} WHERE room=?");
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&query)
                .bind(&old)
                .fetch_one(&db.pool)
                .await?,
            0
        );
    }
    assert!(server.group_state(kim.user, &kim.session).await?.is_none());
    assert!(db.moved_room(&old).await?.is_some());
    Ok(())
}
