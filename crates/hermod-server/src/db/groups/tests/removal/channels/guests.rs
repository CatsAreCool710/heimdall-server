use super::*;
use crate::db::{Guest, groups::channels::Rules};
use hermod_proto::{JoinNote, JoinTicket, TicketTerms, control::Authority, guest::History};

#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_invitation_needs_the_members_actual_signing_key() -> anyhow::Result<()> {
    let Started {
        server,
        room,
        kim,
        mut bo,
        key,
        at,
        ..
    } = channel_room("bo", true, true).await?;
    let db = &server.db;
    let mut sam = Member::new(db, &at.group, "sam").await?;
    let id = room.id();
    let invite = |issuer: &AccountSecret, by: &str, recipient: &AccountSecret, to: &str| {
        let ticket = JoinTicket::random();
        let time = crate::history::now() as u64;
        (
            issuer.sign_ticket(
                &id,
                by,
                (&ticket.hash(), &ticket.key()),
                &TicketTerms::default(),
                time,
            ),
            recipient.sign_join_accept(&id, to, &ticket, 0, false, time),
        )
    };
    let (record, accept) = invite(&kim.secret, "kim@example.org", &bo.secret, "bo@example.org");
    db.join_with_ticket(&id, bo.user, &accept, &record, None, false)
        .await?;
    Box::pin(super::owners::join(&server, &room, &mut bo, &key)).await?;
    let (forged, accept) = invite(
        &kim.secret,
        "bo@example.org",
        &sam.secret,
        "sam@example.org",
    );
    db.join_with_ticket(&id, sam.user, &accept, &forged, None, false)
        .await?;
    assert!(server.group_state(sam.user, &sam.session).await?.is_none());
    let (record, accept) = invite(&bo.secret, "bo@example.org", &sam.secret, "sam@example.org");
    db.join_with_ticket(&id, sam.user, &accept, &record, None, false)
        .await?;
    let (joined, _) = Box::pin(super::owners::join(&server, &room, &mut sam, &key)).await?;
    assert_eq!(joined.actor().account.address, "sam@example.org");
    assert!(!db.is_guest(&id, sam.user).await?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn keeping_a_guest_releases_the_time_limit_on_the_signed_place() -> anyhow::Result<()> {
    let mut group = channel_room("bo", true, true).await?;
    let (guest, join) = visit(&mut group).await?;
    let Started {
        server, kim, bo, ..
    } = group;
    let db = &server.db;
    let at = crate::history::now() as u64;
    let sign = |secret: &AccountSecret| {
        secret.sign_channel_action(
            &guest.room,
            (&join.actor().group.group, join.actor().admitted.unwrap()),
            &guest.address,
            ActionKind::KeepGuest,
            at,
        )
    };
    assert!(!db.keep_guest(&guest, Some(&sign(&bo.secret))).await?);
    assert!(db.is_guest(&guest.room, bo.user).await?);
    let signed = sign(&kim.secret);
    assert!(db.keep_guest(&guest, Some(&signed)).await?);
    assert_eq!(db.kept_action(&guest.room, bo.user).await?, Some(signed));
    assert!(!db.end_guest(&guest, guest.until + 172800).await?);
    assert!(db.is_member(&guest.room, bo.user).await?);
    assert!(!db.is_guest(&guest.room, bo.user).await?);
    let mut conn = db.pool.acquire().await?;
    let live = live::Live::load(&mut conn, &guest.room).await?.unwrap();
    let rules = Rules::load(&mut conn, &live).await?.unwrap();
    let place = places::continuing(&mut conn, &guest.room, &rules.head, &join.actor().account)
        .await?
        .unwrap();
    assert_eq!(place.guest_until, None);
    assert!(!live.held(&mut conn).await?);
    assert!(removals::causes(&mut conn, &live).await?.is_empty());
    Ok(())
}

async fn visit(started: &mut Started) -> anyhow::Result<(Guest, Draft)> {
    let Started {
        server,
        room,
        kim,
        bo,
        start,
        channel,
        at,
        key,
        ..
    } = started;
    let db = &server.db;
    let ticket = JoinTicket::random();
    let time = crate::history::now() as u64;
    let terms = TicketTerms {
        guest: Some(240),
        label: Some("side gate".into()),
        ..Default::default()
    };
    let record = kim.secret.sign_ticket(
        &room.id(),
        "kim@example.org",
        (&ticket.hash(), &ticket.key()),
        &terms,
        time,
    );
    let accepted =
        bo.secret
            .sign_join_accept(&room.id(), "bo@example.org", &ticket, 240, false, time);
    db.join_with_ticket(
        &room.id(),
        bo.user,
        &accepted,
        &record,
        Some(accepted.until() as i64),
        false,
    )
    .await?;
    let note = JoinNote {
        ticket: Some(record),
        accept: Some(accepted),
    };
    let before = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at,
        previous: Some((&before.signed, &before.head)),
        occupied: &before.places,
        channel,
        installed: Some(key),
    };
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let state = bo.state(server).await?;
    let join = bo.device.join_group(
        room,
        &base,
        &bo.slot,
        Join {
            snapshot: Snapshot {
                info: start.object(Object::SealedInfo).unwrap(),
                tree: &before.observer.tree()?,
            },
            note: &note.to_bytes(),
            origin: &keys[0].origin(HOST),
            state: &state,
        },
    )?;
    bo.commit(db, room, key, &join).await?;
    assert_eq!(
        kim.device
            .receive_change(room, &base, &delivery(&join, &[]), |_, _| unreachable!())?,
        Applied::Merged
    );
    Ok((
        db.guests(Some(&room.id()), None, HOST)
            .await?
            .pop()
            .unwrap(),
        join,
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_departure_needs_the_exact_admission_after_the_account_leaves() -> anyhow::Result<()>
{
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("leave.db");
    let mut group = channel_in(Db::open(&path).await?, "bo", true, true).await?;
    let (guest, join) = visit(&mut group).await?;
    let Started {
        server, kim, bo, ..
    } = group;
    let place = join.actor();
    let departure = bo.device.depart(place).unwrap();
    assert!(server.db.forget_member(&guest.room, bo.user).await?);
    assert!(!server.db.is_member(&guest.room, bo.user).await?);
    server.db.close().await;
    drop(server);
    let db = Db::open(&path).await?;
    let count = || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM removal_causes");
    assert!(
        db.departure(place, departure.clone(), kim.user, HOST)
            .await?
            .is_none()
    );
    let mut reused = place.clone();
    reused.admitted = Some(place.admitted.unwrap() + 1);
    assert!(
        db.departure(&reused, departure.clone(), bo.user, HOST)
            .await?
            .is_none()
    );
    assert_eq!(count().fetch_one(&db.pool).await?, 0);
    for _ in 0..2 {
        assert!(matches!(
            db.departure(place, departure.clone(), bo.user, HOST).await?,
            Some(Event::Received { request }) if request == departure.digest()
        ));
        assert_eq!(count().fetch_one(&db.pool).await?, 1);
    }
    assert!(!db.is_member(&guest.room, bo.user).await?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_expiry_after_an_outage_is_atomic_and_replayable() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("guest.db");
    let mut group = channel_in(Db::open(&path).await?, "bo", true, true).await?;
    let (guest, join) = visit(&mut group).await?;
    let Started {
        server,
        room,
        mut kim,
        mut bo,
        staff,
        key,
        channel,
        ..
    } = group;
    let config = server.config.clone();
    let db = server.db.clone();
    let name = room.id();
    let later = guest.until + 2 * 86400;
    let accept = guest.accept.as_ref().unwrap();
    assert!(!accept.ended(later as u64));
    let authority = Authority {
        channel,
        private: true,
        revision: join.attempt().control_revision,
        roster: Digest(staff.rosters[0].hash()),
        policy: staff.policy.as_ref().map(hermod_proto::control::rules_hash),
        transition: None,
    };
    drop(server);
    db.close().await;
    // First observation after two days offline. Interrupt exactly
    // between recording the cause and releasing the capacity row.
    let db = Db::open(&path).await?;
    sqlx::query("CREATE TRIGGER stop_expiry BEFORE DELETE ON channel_members BEGIN SELECT RAISE(ABORT,'interrupted'); END")
        .execute(&db.pool).await?;
    let error = db.end_guest(&guest, later).await.unwrap_err();
    assert!(format!("{error:#}").contains("interrupted"), "{error:#}");
    assert!(db.is_member(&name, guest.user_id).await?);
    let count = || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM removal_causes");
    assert_eq!(count().fetch_one(&db.pool).await?, 0);
    sqlx::query("DROP TRIGGER stop_expiry")
        .execute(&db.pool)
        .await?;
    let permit = db
        .send_permit(&name, kim.user, Some(&kim.session), None)
        .await?
        .unwrap();
    assert!(db.end_guest(&guest, later).await?);
    assert!(permit.send(|| ()).is_none());
    assert_eq!(count().fetch_one(&db.pool).await?, 1);
    db.close().await;
    let db = Db::open(&path).await?;
    let server = AppState::open(config, db.clone(), false).await?;
    assert!(!db.end_guest(&guest, later + 1).await?);
    assert_eq!(count().fetch_one(&db.pool).await?, 1);
    assert!(!db.is_member(&name, guest.user_id).await?);
    assert!(
        db.send_permit(&name, kim.user, Some(&kim.session), None)
            .await?
            .is_none()
    );
    let Some(Event::Evidence { manifest }) = server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing guest proof")
    };
    let ann = fetch(&db, &kim, &manifest).await?.unwrap();
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let pending = ann.state.open(&origin.key.key).unwrap();
    assert!(pending.held);
    assert_eq!(pending.proposals.len(), 1);
    assert_eq!(pending.proposals[0].target.place, *join.actor());
    assert_eq!(ann.rosters, staff.rosters);
    let restored = kim.device.saved_admissions(&room)?;
    let [(leaf, proof)] = restored.as_slice() else {
        panic!("missing sealed admission after the outage")
    };
    assert_eq!(*leaf, join.actor().leaf);
    assert_eq!(&proof.head, join.head());
    let history = History {
        place: join.actor(),
        head: proof.head.digest(),
        room_at_issue: &name,
        authority: &authority,
        roster: &staff.rosters[0],
        member_issuer: None,
        current: &staff,
        effective: Some(accept),
    };
    assert!(room.guest_ended(&pending.available[0].source, &history, later as u64));
    let current = live::Live::load(&mut *db.pool.acquire().await?, &name)
        .await?
        .unwrap();
    let base = Base {
        at: &current.at,
        occupied: &current.places,
        previous: Some((&current.signed, &current.head)),
        channel: &current.head.channel,
        installed: Some(&key),
    };
    kim.device
        .synchronize(&base, &origin, &ann.state, |_, _| false)?;
    let by = current.member(&kim.session).unwrap();
    let removal = kim.device.carry_batch(&room, &base, by, true, |a, e| {
        a == history.place && room.guest_ended(&e.source, &history, later as u64)
    })?;
    let at = kim.commit(&db, &room, &key, &removal).await?;
    assert!(kim.device.saved_admissions(&room)?.is_empty());
    assert_eq!(count().fetch_one(&db.pool).await?, 0);
    assert!(
        !kim.state(&server)
            .await?
            .open(&origin.key.key)
            .unwrap()
            .held
    );
    let (data, backing): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT change,evidence FROM group_replay WHERE room=? AND epoch=?")
            .bind(&name)
            .bind(at.epoch as i64)
            .fetch_one(&db.pool)
            .await?;
    assert_eq!(Some(data.as_slice()), removal.object(Object::Commit));
    assert!(!data.windows(9).any(|w| w == b"side gate"));
    let saved: replay::Saved = serde_json::from_slice(&backing)?;
    assert_eq!(saved.evidence.rosters, staff.rosters);
    let replay = Delivery {
        attempt: &saved.commit.attempt,
        actor: &saved.evidence.actor,
        head: &saved.head,
        wire: &data,
        sealed_join: None,
        proposals: &saved.evidence.proposals,
        replacement: None,
    };
    let mut audited = false;
    assert_eq!(
        bo.device.receive_change(&room, &base, &replay, |a, e| {
            assert_eq!(a, history.place);
            assert!(room.guest_ended(&e.source, &history, accept.until() + 7 * 86400));
            audited = true;
            Judgment::Supported
        })?,
        Applied::Removed
    );
    assert!(audited);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_or_forged_admission_pauses_without_manufacturing_a_proposal() -> anyhow::Result<()>
{
    let mut group = channel_room("bo", true, true).await?;
    let (guest, join) = visit(&mut group).await?;
    let db = &group.server.db;
    let saved: Vec<u8> =
        sqlx::query_scalar("SELECT guest_proof FROM group_admissions WHERE leaf=?")
            .bind(join.actor().leaf)
            .fetch_one(&db.pool)
            .await?;
    let mut bad: serde_json::Value = serde_json::from_slice(&saved)?;
    bad["admission"]["signature"] = serde_json::Value::String(hermod_proto::to_b64(&[0; 64]));
    let when = guest.until + 172800;
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let mut first = None;
    for bytes in [None, Some(serde_json::to_vec(&bad)?)] {
        sqlx::query("UPDATE group_admissions SET guest_proof=? WHERE leaf=?")
            .bind(bytes)
            .bind(join.actor().leaf)
            .execute(&db.pool)
            .await?;
        assert!(!db.end_guest(&guest, when).await?);
        assert!(db.is_member(&guest.room, guest.user_id).await?);
        let state = group
            .kim
            .state(&group.server)
            .await?
            .open(&keys[0].key)
            .unwrap();
        assert!(state.held && state.proposals.is_empty());
        assert!(
            db.send_permit(&guest.room, group.kim.user, Some(&group.kim.session), None)
                .await?
                .is_none()
        );
        assert_eq!(*first.get_or_insert(state.position.clone()), state.position);
    }
    sqlx::query("UPDATE group_admissions SET guest_proof=? WHERE leaf=?")
        .bind(saved)
        .bind(join.actor().leaf)
        .execute(&db.pool)
        .await?;
    assert!(db.end_guest(&guest, when).await?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reissued_pass_defeats_a_stale_sweep_and_an_already_issued_remove() -> anyhow::Result<()>
{
    for proposed in [false, true] {
        let mut group = channel_room("bo", true, true).await?;
        let (guest, _) = visit(&mut group).await?;
        let Started {
            server, kim, bo, ..
        } = group;
        let db = &server.db;
        let later = guest.until + 172800;
        if proposed {
            assert!(db.end_guest(&guest, later).await?);
            assert!(matches!(
                server.group_state(kim.user, &kim.session).await?,
                Some(Event::Evidence { .. })
            ));
        }
        let old = live::Live::load(&mut *db.pool.acquire().await?, &guest.room)
            .await?
            .unwrap();
        let ticket = JoinTicket::random();
        let time = guest.accept.as_ref().unwrap().at;
        let record = kim.secret.sign_ticket(
            &guest.room,
            "kim@example.org",
            (&ticket.hash(), &ticket.key()),
            &TicketTerms {
                guest: Some(240),
                ..Default::default()
            },
            time,
        );
        let renewed =
            bo.secret
                .sign_join_accept(&guest.room, &guest.address, &ticket, 240, false, time);
        // Even a replacement with exactly the same end time is distinct.
        db.join_with_ticket(
            &guest.room,
            bo.user,
            &renewed,
            &record,
            Some(guest.until),
            false,
        )
        .await?;
        assert!(!db.end_guest(&guest, later).await?);
        let current = db
            .guests(Some(&guest.room), None, HOST)
            .await?
            .pop()
            .unwrap();
        assert_eq!(current.accept, Some(renewed));
        assert!(!db.end_guest(&current, later).await?);
        let mut conn = db.pool.acquire().await?;
        let live = live::Live::load(&mut conn, &guest.room).await?.unwrap();
        assert!(live.at.revision > old.at.revision);
        assert!(live.held(&mut conn).await?);
        assert!(removals::causes(&mut conn, &live).await?.is_empty());
        assert!(
            removals::authorized(&mut conn, &old, old.member(&kim.session).unwrap())
                .await?
                .is_none()
        );
        drop(conn);
        let keys = crate::federation::keys::published(db, crate::history::now()).await?;
        let state = kim.state(&server).await?.open(&keys[0].key).unwrap();
        assert!(state.held && state.proposals.is_empty());
    }
    Ok(())
}
