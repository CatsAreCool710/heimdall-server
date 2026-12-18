use super::*;
use hermod_proto::proposed::Idle;

pub(super) async fn exercise(
    server: &AppState,
    room: &RoomKey,
    kim: &mut Member,
    bo: &mut Member,
    place: &Admission,
) -> anyhow::Result<()> {
    let db = &server.db;
    let name = room.id();
    // Bo joined Kim. Only Kim witnessed the other member arrive.
    let earlier = bo.device.observation(&name, 0).unwrap();
    assert_eq!(earlier.admitted, None);
    assert!(!earlier.saw_change);
    let later = kim.device.observation(&name, place.leaf).unwrap();
    assert_eq!(later.admitted, place.admitted);
    assert!(later.saw_change);
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let original = kim.state(server).await?;
    let days = server.settings().idle_days;
    let now = crate::history::now();
    let since = now - i64::from(days) * 86400;
    let age = |observed: i64| {
        sqlx::query("UPDATE group_admissions SET idle_since=? WHERE room=? AND leaf=?")
            .bind(observed)
            .bind(&name)
            .bind(place.leaf)
    };
    // Move the observed interval, never the host's signing time before
    // the key was issued. Check one second short and the exact boundary.
    age(since + 1).execute(&db.pool).await?;
    server.observe_idle(&name, now, true).await?;
    age(since).execute(&db.pool).await?;
    server.observe_idle(&name, now, false).await?;
    assert_eq!(kim.state(server).await?, original);
    let prior = live::Live::load(&mut *db.pool.acquire().await?, &name)
        .await?
        .unwrap();
    let base = Base {
        at: &prior.at,
        occupied: &prior.places,
        installed: Some(&prior.key),
        previous: Some((&prior.signed, &prior.head)),
        channel: &prior.head.channel,
    };
    bo.device
        .synchronize(&base, &origin, &original, |_, _| false)?;
    let renew = bo.device.renew_group(room, &base, place)?;
    let refresh = hermod_proto::due::Due::Refresh;
    let rules = hermod_proto::due::Due::Rules;
    let control = db.add_due(&name, &rules, now).await?;
    db.add_due(&name, &refresh, now).await?;
    db.add_due(&name, &refresh, now).await?;
    db.add_due("other", &refresh, now).await?;
    let at = bo.commit(db, room, &prior.key, &renew).await?;
    assert_eq!(db.dues(&name).await?, [(control, rules)]);
    assert_eq!(db.dues("other").await?.len(), 1);
    let later = db.add_due(&name, &refresh, now).await?;
    let m = renew.authorize(&bo.device, &bo.proof).unwrap();
    let answer = db
        .group_submit(bo.user, &bo.session, &m, &room.auth_key(), &prior.key)
        .await?;
    assert!(matches!(answer,Some(Event::Status{status}) if status.outcome==Outcome::Accepted));
    assert_eq!(db.dues(&name).await?.last(), Some(&(later, refresh)));
    kim.device
        .receive_change(room, &base, &delivery(&renew, &[]), |_, _| unreachable!())?;
    // The renewal won the race before a sweep for the original interval.
    server.observe_idle(&name, now, true).await?;
    let after = kim.state(server).await?;
    assert!(!after.open(&origin.key.key).unwrap().held);
    age(since).execute(&db.pool).await?;
    server.observe_idle(&name, now, true).await?;
    let signed = kim.state(server).await?;
    let state = signed.open(&origin.key.key).unwrap();
    assert!(state.held);
    assert_eq!(state.position.revision, at.revision + 1);
    assert_eq!(state.proposals.len(), 1);
    assert_eq!(state.proposals[0].target.place, *place);
    server.observe_idle(&name, now, true).await?;
    assert_eq!(signed, kim.state(server).await?);
    let live = live::Live::load(&mut *db.pool.acquire().await?, &name)
        .await?
        .unwrap();
    let base = Base {
        at: &live.at,
        occupied: &live.places,
        installed: Some(&live.key),
        previous: Some((&live.signed, &live.head)),
        channel: &live.head.channel,
    };
    kim.device
        .synchronize(&base, &origin, &signed, |_, _| false)?;
    let by = live.member(&kim.session).unwrap();
    let policy = Idle::policy(HOST, days);
    assert!(
        kim.device
            .carry_batch(room, &base, by, true, |a, e| e
                .source
                .covers_idle(a, &origin, policy, None, now))
            .is_err()
    );
    // Replaying the observation later cannot fill a one-second gap
    // in the member's record at issuance.
    assert!(
        kim.device
            .carry_batch(room, &base, by, true, |a, e| e.source.covers_idle(
                a,
                &origin,
                policy,
                Some(since + 1),
                now + 1
            ))
            .is_err()
    );
    let removal = kim.device.carry_batch(room, &base, by, true, |a, e| {
        e.source.covers_idle(a, &origin, policy, Some(since), now)
    })?;
    kim.commit(db, room, &live.key, &removal).await?;
    let clear = kim.state(server).await?.open(&origin.key.key).unwrap();
    assert!(!clear.held);
    assert_eq!(clear.position.epoch, at.epoch + 1);
    Ok(())
}
