use super::*;
use hermod_proposer::Proposer as Signer;
use hermod_proto::keylog::{Discovery, VerifiedProposer};

pub(super) async fn inspect(
    server: &AppState,
    installed: &Proposer,
) -> anyhow::Result<VerifiedProposer> {
    let now = crate::history::now();
    let q = Discovery::begin(HOST, None, None, now)
        .unwrap()
        .inspect(installed.generation)
        .unwrap();
    let proof = server.key_log.proposer(q.request().clone()).await?.unwrap();
    let keys = crate::federation::keys::published(&server.db, now).await?;
    Ok(
        q.verify(&proof, &keys[0].origin(HOST), crate::history::now())
            .unwrap(),
    )
}

async fn available(db: &Db, key: &Proposer) -> anyhow::Result<bool> {
    let mut conn = db.pool.acquire().await?;
    Ok(Signer::load(&Storage::new(&mut conn), &key.key).is_ok())
}

async fn rotate(s: &Started) -> anyhow::Result<Proposer> {
    let db = &s.server.db;
    assert!(
        db.request_proposer_rotation(s.key.generation, false)
            .await?
    );
    let logged = inspect(&s.server, &s.key).await?;
    assert_eq!(
        logged.status_of(&s.key).unwrap().status,
        KeyStatus::Retiring
    );
    assert!(available(db, &s.key).await?);
    let next = logged.active().unwrap();
    assert_eq!(next.generation, s.key.generation + 1);
    assert_ne!(next.key, s.key.key);
    Ok(next.clone())
}

async fn second_group(s: &Started) -> anyhow::Result<RoomKey> {
    let db = &s.server.db;
    let room = RoomKey::for_channel("hall", HOST, Reach::Federated);
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let mut ana = Member::new(db, &group, "ana").await?;
    let roster = NextRoster::first(&room.id()).roster(vec![Admin {
        address: "ana@example.org".into(),
        key: ana.secret.identity_key(),
        level: Level::Owner,
    }]);
    let staff = ChannelState::start(&room.id(), ana.secret.sign_roster(&roster)).unwrap();
    assert!(
        db.create_channel(
            "hall",
            HOST,
            &staff,
            crate::db::public::operator(db).await,
            Reach::Federated
        )
        .await?
        .unwrap()
        .is_some()
    );
    start_for(&s.server, &room, &mut ana, group, &s.key).await?;
    Ok(room)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_old_group_releases_the_key_even_after_two_rotations_and_a_crash()
-> anyhow::Result<()> {
    let mut s = channel_room("bo", true, false).await?;
    let second = second_group(&s).await?;
    let middle = rotate(&s).await?;
    let server = &s.server;
    let db = &server.db;
    assert!(
        db.request_proposer_rotation(middle.generation, false)
            .await?
    );
    let logged = inspect(server, &s.key).await?;
    let active = logged.active().unwrap();
    assert_eq!(active.generation, s.key.generation + 2);
    assert!(!available(db, &middle).await?);
    let held = logged.status_of(&s.key).unwrap();
    assert_eq!(held.status, KeyStatus::Retiring);
    let state = s.kim.state(server).await?;
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let pos = state.open(&origin.key.key).unwrap().position;
    let head = s.start.head().open(&s.start.actor().device_key).unwrap();
    let base = Base {
        channel: &s.channel,
        at: &pos,
        installed: Some(held),
        occupied: std::slice::from_ref(s.start.actor()),
        previous: Some((s.start.head(), &head)),
    };
    s.kim
        .device
        .synchronize(&base, &origin, &state, |_, _| false)?;
    let change = s
        .kim
        .device
        .rotate(&s.room, &base, s.start.actor(), active)?;
    s.kim.commit(db, &s.room, active, &change).await?;
    {
        let mut conn = db.pool.acquire().await?;
        let old = Signer::load(&Storage::new(&mut conn), &s.key.key)?;
        for (id, expected, allowed) in [(s.room.id(), active, false), (second.id(), held, true)] {
            let live = live::Live::load(&mut conn, &id).await?.unwrap();
            assert_eq!(live.status, *expected);
            let at = Current {
                at: &live.at,
                occupied: &live.places,
                installed: Some(&live.status),
            };
            let target = live.observer.target(&at, &live.places[0])?;
            assert_eq!(old.remove(target).is_ok(), allowed);
        }
    }
    let mut tx = db.begin_write().await?;
    crate::db::generations::end(&mut tx, &second.id()).await?;
    assert!(Signer::load(&Storage::new(&mut tx), &s.key.key).is_err());
    tx.rollback().await?;
    assert!(available(db, &s.key).await?);
    let mut tx = db.begin_write().await?;
    crate::db::generations::end(&mut tx, &second.id()).await?;
    tx.commit().await?;
    assert!(!available(db, &s.key).await?);
    assert!(available(db, active).await?);
    // Crash between retiring the pair and publishing its final status.
    let log = KeyLog::open(db, &server.config).await?;
    assert_eq!(log.current_proposer().await?, *active);
    let count = db.key_log_entries().await?.len();
    drop(log);
    let log = KeyLog::open(db, &server.config).await?;
    assert_eq!(db.key_log_entries().await?.len(), count);
    let q = Discovery::begin(
        HOST,
        Some(logged.log()),
        Some(active),
        crate::history::now(),
    )
    .unwrap()
    .inspect(s.key.generation)
    .unwrap();
    let proof = log.proposer(q.request().clone()).await?.unwrap();
    let now = q.verify(&proof, &origin, crate::history::now()).unwrap();
    assert_eq!(now.active(), Some(active));
    assert_eq!(now.status_of(held).unwrap().status, KeyStatus::Retired);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn another_rotation_during_owner_review_keeps_the_remove_and_replaces_the_review()
-> anyhow::Result<()> {
    let s = channel_room("bo", true, true).await?;
    let server = &s.server;
    let middle = rotate(&s).await?;
    let mut phone = replace(server, &s.kim, &s.at.group).await?;
    let one = prepare(&s, &mut phone).await?;
    assert!(matches!(
        one.send(server, phone.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    assert_eq!(reviews(&server.db).await?, 1);
    let keys = crate::federation::keys::published(&server.db, crate::history::now()).await?;
    let before = phone.state(server).await?.open(&keys[0].key).unwrap();
    assert!(
        server
            .db
            .request_proposer_rotation(middle.generation, false)
            .await?
    );
    let active = server.key_log.current_proposer().await?;
    assert_eq!(active.generation, middle.generation + 1);
    // The previous Owner request must already be unusable before
    // the first device asks for an updated removal announcement.
    let stale = Request::RestartReview {
        position: one.state.position.clone(),
    };
    assert!(
        server
            .restart_state(phone.user, &phone.session, &stale)
            .await?
            .is_none()
    );
    let after = phone.state(server).await?.open(&keys[0].key).unwrap();
    assert_eq!(before.proposals, after.proposals);
    assert!(after.position.revision > before.position.revision);
    assert_eq!(reviews(&server.db).await?, 0);
    assert!(
        server
            .restart_state(
                phone.user,
                &phone.session,
                &Request::RestartReview {
                    position: one.state.position.clone()
                }
            )
            .await?
            .is_none()
    );
    let replacement = prepare(&s, &mut phone).await?;
    assert_ne!(one.signed.digest(), replacement.signed.digest());
    assert!(phone.device.restart_room(one.draft.attempt()).is_err());
    assert!(phone.device.draft(&one.room.id())?.is_none());
    assert!(phone.device.retained(one.draft.actor()).is_err());
    assert_eq!(
        phone
            .device
            .saved_start(&one.state.authority.channel, &one.state.position.group)?
            .unwrap()
            .attempt,
        *replacement.draft.attempt()
    );
    assert!(matches!(
        replacement.send(server, phone.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    replacement.approve(server, &s.staff, &phone).await?;
    assert!(
        matches!(replacement.send(server,phone.user).await?,Some(Event::Status{status}) if status.outcome == Outcome::Accepted)
    );
    let live = live::Live::load(
        &mut *server.db.pool.acquire().await?,
        &replacement.room.id(),
    )
    .await?
    .unwrap();
    assert_eq!(live.key, active);
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Timing {
    Unchanged,
    BeforeDelisting,
    AfterFreeze,
}

async fn activate(private: bool, when: Timing) -> anyhow::Result<()> {
    let s = channel_room("bo", true, private).await?;
    let server = &s.server;
    let db = &server.db;
    if when == Timing::BeforeDelisting {
        rotate(&s).await?;
    }
    let mut phone = replace(server, &s.kim, &s.at.group).await?;
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let earlier = if when == Timing::AfterFreeze {
        let (_, state, _) = freeze(server, &phone).await?;
        let old = phone.state(server).await?.open(&keys[0].key).unwrap();
        assert_eq!(old.position, state.position);
        rotate(&s).await?;
        Some(old)
    } else {
        None
    };
    let active = server.key_log.current_proposer().await?;
    let work = phone.state(server).await?.open(&keys[0].key).unwrap();
    assert!(work.held);
    assert_eq!(work.generation, s.key.generation);
    assert_eq!(work.proposals.len(), 1);
    assert_eq!(work.available.len(), 1);
    assert_eq!(work.proposals[0].target.place, *s.start.actor());
    if let Some(old) = earlier {
        assert_eq!(old.proposals, work.proposals);
        assert!(work.position.revision > old.position.revision);
    }
    assert!(
        db.send_permit(
            &s.room.id(),
            phone.user,
            Some(&phone.session),
            Some(s.at.epoch)
        )
        .await?
        .is_none()
    );
    let one = prepare(&s, &mut phone).await?;
    assert_eq!(one.state.installed, s.key.generation);
    if private {
        assert!(matches!(
            one.send(server, phone.user).await?,
            Some(Event::WaitingForOwner { .. })
        ));
        one.approve(server, &s.staff, &phone).await?;
    }
    let result = one.send(server, phone.user).await?;
    assert!(
        matches!(result, Some(Event::Status{ref status}) if status.outcome == Outcome::Accepted),
        "{:?}",
        refusal(&result)
    );
    assert_eq!(s.room.id() != one.room.id(), private);
    let live = live::Live::load(&mut *db.pool.acquire().await?, &one.room.id())
        .await?
        .unwrap();
    assert_eq!(live.key, active);
    assert_eq!(live.at.group.generation, s.at.group.generation + 1);
    assert_eq!(live.at.epoch, 1);
    assert_eq!(live.places, [one.draft.actor().clone()]);
    assert!(available(db, &active).await?);
    if when != Timing::Unchanged {
        // Erased in the activation write, even before the next lookup.
        assert!(!available(db, &s.key).await?);
        let logged = inspect(server, &s.key).await?;
        assert_eq!(logged.active(), Some(&active));
        assert_eq!(logged.status_of(&s.key).unwrap().status, KeyStatus::Retired);
    }
    // A lost answer cannot cause retirement or creation twice.
    let result = server
        .restart_submit(
            phone.user,
            &one.session,
            &one.mutation,
            &one.room.auth_key(),
        )
        .await?;
    assert!(matches!(result, Some(Event::Status{status}) if status.outcome == Outcome::Accepted));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn private_replacement_activates_with_owner_approval_across_rotation() -> anyhow::Result<()> {
    for timing in [
        Timing::Unchanged,
        Timing::BeforeDelisting,
        Timing::AfterFreeze,
    ] {
        Box::pin(activate(true, timing)).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn public_replacement_activates_at_the_same_room_across_rotation() -> anyhow::Result<()> {
    for timing in [
        Timing::Unchanged,
        Timing::BeforeDelisting,
        Timing::AfterFreeze,
    ] {
        Box::pin(activate(false, timing)).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn revoking_a_retained_signer_cancels_its_work_without_rotating_the_successor()
-> anyhow::Result<()> {
    for signed in [true, false] {
        let s = channel_room("bo", true, false).await?;
        let server = &s.server;
        let active = rotate(&s).await?;
        let mut phone = replace(server, &s.kim, &s.at.group).await?;
        let one = if signed {
            Some(prepare(&s, &mut phone).await?)
        } else {
            None
        };
        assert!(
            !server
                .db
                .request_proposer_rotation(s.key.generation, false)
                .await?
        );
        assert!(
            server
                .db
                .request_proposer_rotation(s.key.generation, true)
                .await?
        );
        if let Some(one) = &one {
            assert!(
                !matches!(one.send(server,phone.user).await?, Some(Event::Status{status}) if status.outcome==Outcome::Accepted)
            );
        }
        let keys = crate::federation::keys::published(&server.db, crate::history::now()).await?;
        let state = phone.state(server).await?.open(&keys[0].key).unwrap();
        let logged = inspect(server, &s.key).await?;
        assert_eq!(logged.active(), Some(&active));
        assert_eq!(logged.status_of(&s.key).unwrap().status, KeyStatus::Revoked);
        assert!(!available(&server.db, &s.key).await?);
        assert!(state.held && state.proposals.is_empty());
        assert_eq!(state.canceled.len(), usize::from(signed));
        for c in state.canceled {
            assert!(c.revoked_by(&s.key, &logged));
        }
        assert!(
            server
                .restart_state(
                    phone.user,
                    &phone.session,
                    &Request::RestartState {
                        position: state.position
                    }
                )
                .await?
                .is_none()
        );
        assert!(
            server
                .db
                .send_permit(
                    &s.room.id(),
                    phone.user,
                    Some(&phone.session),
                    Some(s.at.epoch)
                )
                .await?
                .is_none()
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM removal_causes")
                .fetch_one(&server.db.pool)
                .await?,
            1
        );
    }
    Ok(())
}
