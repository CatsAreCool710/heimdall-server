use super::*;
use hermod_proto::{
    Reach,
    due::ActionKind,
    moderation::{Admin, Level, NextRoster, Policy},
    proposed::{Announcement, Cause, Superseding, matches_authorities},
    wire::Request,
};

async fn fetch(
    db: &Db,
    member: &Member,
    m: &hermod_proto::objects::Manifest,
) -> anyhow::Result<Option<Announcement>> {
    let mut bytes = vec![];
    for index in 0..m.count {
        let ask = Request::Fetch {
            manifest: m.clone(),
            index,
        };
        let Some(Event::Part { part }) = db
            .group_snapshot(member.user, &member.session, &ask)
            .await?
        else {
            return Ok(None);
        };
        assert_eq!(&part.manifest, m);
        assert_eq!(part.index, index);
        bytes.extend(part.bytes);
    }
    assert!(m.matches(&bytes));
    Ok(Some(serde_json::from_slice(&bytes)?))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lifted_ban_cannot_cancel_a_kick_and_replay_keeps_the_original_staff()
-> anyhow::Result<()> {
    let db = Db::open_in_memory().await?;
    let server = AppState::open(
        Arc::new(Config {
            domain: HOST.into(),
            ..Default::default()
        }),
        db.clone(),
        false,
    )
    .await?;
    let key = server.key_log.current_proposer().await?;
    let room = RoomKey::for_channel("den", HOST, Reach::Federated);
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let mut kim = Member::new(&db, &group, "kim").await?;
    let mut bo = Member::new(&db, &group, "bo").await?;
    let owner = Admin {
        address: "kim@example.org".into(),
        key: kim.secret.identity_key(),
        level: Level::Owner,
    };
    let roster = NextRoster::first(&room.id()).roster(vec![owner.clone()]);
    let mut staff = ChannelState::start(&room.id(), kim.secret.sign_roster(&roster)).unwrap();
    let first_roster = staff.rosters[0].clone();
    let rules = |version, roster, banned| Policy {
        room: room.id(),
        roster,
        version,
        banned,
        ..Default::default()
    };
    staff.policy = Some(kim.secret.sign_policy(&rules(1, 1, vec![])));
    assert!(
        db.create_channel("den", HOST, Some(&staff), None, Reach::Federated)
            .await?
            .unwrap()
            .is_some()
    );
    let Some(Event::Preparation {
        channel: Some(channel),
        control_revision,
        revision,
        ..
    }) = server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing channel")
    };
    let at = Position {
        group,
        epoch: 0,
        revision,
        control_revision,
    };
    let first = [kim.slot.admission(0, Some(0))?];
    let base = Base {
        at: &at,
        occupied: &first,
        channel: &channel,
        installed: Some(&key),
        previous: None,
    };
    let start = kim.device.start_group(&room, &base, &kim.slot)?;
    let at = kim.commit(&db, &room, &key, &start).await?;
    let before = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &at,
        previous: Some((&before.signed, &before.head)),
        ..base
    };
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let state = bo.state(&server).await?;
    let join = bo.device.join_group(
        &room,
        &base,
        &bo.slot,
        Join {
            snapshot: Snapshot {
                info: start.object(Object::SealedInfo).unwrap(),
                tree: &before.observer.tree()?,
            },
            note: b"admission",
            origin: &origin,
            state: &state,
        },
    )?;
    let at = bo.commit(&db, &room, &key, &join).await?;
    assert_eq!(
        kim.device
            .receive_change(&room, &base, &delivery(&join, &[]), |_, _| unreachable!())?,
        Applied::Merged
    );
    let place = join.actor();
    let now = crate::history::now();
    let action = |secret: &AccountSecret, epoch| {
        secret.sign_channel_action(
            &room.id(),
            (&at.group.group, epoch),
            &place.account.address,
            ActionKind::Kick,
            now as u64,
        )
    };
    for bad in [
        action(&bo.secret, at.epoch),
        action(&kim.secret, at.epoch - 1),
        action(&kim.secret, at.epoch + 1),
    ] {
        assert_eq!(db.signed_kick(&room.id(), &bad, now).await?, Some(false));
    }
    staff.policy = Some(
        kim.secret
            .sign_policy(&rules(2, 1, vec![place.account.address.clone()])),
    );
    db.set_channel_state(HOST, &room.id(), &staff).await?;
    let Some(Event::Evidence { manifest: old }) =
        server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing ban")
    };
    assert!(fetch(&db, &bo, &old).await?.is_none());
    let ann = fetch(&db, &kim, &old).await?.unwrap();
    let ban = ann.state.open(&origin.key.key).unwrap();
    assert_eq!(ban.available.len(), 1);
    assert!(matches!(ban.available[0].source, Cause::Ban { .. }));
    assert_eq!(ban.proposals[0].target.place, *place);
    assert_eq!(ann.rosters, std::slice::from_ref(&first_roster));
    let kick = action(&kim.secret, at.epoch);
    assert_eq!(db.signed_kick(&room.id(), &kick, now).await?, Some(true));
    assert!(fetch(&db, &kim, &old).await?.is_none());
    let Some(Event::Evidence { manifest: both }) =
        server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing overlap")
    };
    let overlapping = fetch(&db, &kim, &both)
        .await?
        .unwrap()
        .state
        .open(&origin.key.key)
        .unwrap();
    assert_eq!(overlapping.proposals.len(), 1);
    assert_eq!(overlapping.proposals[0].target.overlaps.len(), 1);
    // Re-sign without the ban under a later roster. The kick still
    // needs the staff list that was in force at its own epoch.
    let next = staff.admins(None).unwrap().next().unwrap().roster(vec![
        owner,
        Admin {
            address: "sam@hermod.test".into(),
            level: Level::Moderator,
            key: AccountSecret::generate().identity_key(),
        },
    ]);
    assert!(staff.extend(kim.secret.sign_roster(&next)));
    staff.policy = Some(kim.secret.sign_policy(&rules(3, 2, vec![])));
    db.set_channel_state(HOST, &room.id(), &staff).await?;
    assert!(fetch(&db, &kim, &both).await?.is_none());
    let Some(Event::Evidence { manifest: current }) =
        server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing kick")
    };
    let ann = fetch(&db, &kim, &current).await?.unwrap();
    let pending = ann.state.open(&origin.key.key).unwrap();
    assert!(matches!(pending.available[0].source, Cause::Kick { .. }));
    assert!(pending.proposals[0].target.overlaps.is_empty());
    assert_eq!(
        pending.proposals[0].target.reference,
        ban.proposals[0].target.reference
    );
    assert!(
        pending
            .canceled
            .iter()
            .any(|c| c.cause == ban.available[0].id
                && matches!(c.superseding, Superseding::Rules { .. }))
    );
    assert!(matches_authorities(&pending.available, &ann.rosters));
    assert_eq!(ann.rosters, std::slice::from_ref(&first_roster));
    let current = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &current.at,
        occupied: &current.places,
        previous: Some((&current.signed, &current.head)),
        ..base
    };
    kim.device
        .synchronize(&base, &origin, &ann.state, |_, _| false)?;
    let removal = kim
        .device
        .carry_batch(&room, &base, &first[0], true, |a, e| {
            e.source.covers_kick(a, &current.at)
                && e.source.authorized_action(
                    e.source.authority().unwrap(),
                    &first_roster,
                    &room.id(),
                    &a.account.address,
                )
        })?;
    let at = kim.commit(&db, &room, &key, &removal).await?;
    let data = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT evidence FROM group_replay WHERE room=? AND epoch=?",
    )
    .bind(room.id())
    .bind(at.epoch as i64)
    .fetch_one(&db.pool)
    .await?;
    let saved: replay::Saved = serde_json::from_slice(&data)?;
    assert_eq!(saved.evidence.proposals, pending.proposals);
    assert_eq!(saved.evidence.rosters, [first_roster]);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM removal_causes")
            .fetch_one(&db.pool)
            .await?,
        0
    );
    Ok(())
}
