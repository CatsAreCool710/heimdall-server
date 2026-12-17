use super::*;
use hermod_proto::proposed::Cause;

pub(super) async fn exercise(
    server: &AppState,
    room: &RoomKey,
    kim: &mut Member,
    bo: &Member,
    place: &Admission,
) -> anyhow::Result<()> {
    let db = &server.db;
    let name = room.id();
    let config = &server.config;
    let now = crate::history::now();
    let keys = crate::federation::keys::published(db, now).await?;
    let origin = keys[0].origin(HOST);
    let before = kim.state(server).await?.open(&origin.key.key).unwrap();
    assert!(!before.held);
    // A continuing public channel. The MLS admission alone must
    // suffice even with no channel membership rows.
    assert!(db.member_rooms(bo.user).await?.is_empty());
    assert!(
        db.set_disabled(crate::db::RestrictionBy::operator(config), "bo", true)
            .await?
    );
    assert!(!kim.state(server).await?.open(&origin.key.key).unwrap().held);
    assert!(
        db.set_disabled(crate::db::RestrictionBy::operator(config), "bo", false)
            .await?
    );
    let permit = db
        .send_permit(
            &name,
            kim.user,
            Some(&kim.session),
            Some(before.position.epoch),
        )
        .await?
        .unwrap();
    assert!(db.erase_settled(bo.user, config).await.is_err());
    assert!(db.delete_user("bo").await.is_err());
    assert!(db.find_user("bo").await?.is_some());
    db.begin_settlement(bo.user, HOST).await?;
    // A storage failure must roll back both the cause and erasure.
    sqlx::query("CREATE TRIGGER stop_erase BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT,'interrupted'); END").execute(&db.pool).await?;
    let error = db.erase_settled(bo.user, config).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("interrupted"),
        "failed before injected interruption: {error:#}"
    );
    assert!(db.find_user("bo").await?.is_some());
    for sql in [
        "SELECT count(*) FROM closed_lifetimes",
        "SELECT count(*) FROM removal_causes",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(sql)
                .fetch_one(&db.pool)
                .await?,
            0
        );
    }
    sqlx::query("DROP TRIGGER stop_erase")
        .execute(&db.pool)
        .await?;
    assert_eq!(
        kim.state(server).await?.open(&origin.key.key).unwrap(),
        before
    );
    let current = db
        .send_permit(&name, kim.user, Some(&kim.session), None)
        .await?
        .unwrap();
    db.erase_settled(bo.user, config).await?;
    assert!(current.send(|| ()).is_none());
    assert!(permit.send(|| ()).is_none());
    assert!(db.find_user("bo").await?.is_none());
    let next = db.create_user("bo", "a new password").await?;
    db.set_identity(next.id, &bo.secret.identity_info()).await?;
    let mut replacement = place.clone();
    replacement.account = db
        .local_principal(&place.account.address, HOST)
        .await?
        .unwrap();
    assert_ne!(replacement.account.incarnation, place.account.incarnation);
    let signed = kim.state(server).await?;
    let state = signed.open(&origin.key.key).unwrap();
    assert!(state.held);
    assert_eq!(state.position.revision, before.position.revision + 1);
    assert_eq!(state.proposals.len(), 1);
    assert_eq!(state.proposals[0].target.place, *place);
    let e = &state.available[0];
    let Cause::Closed { event } = &e.source else {
        panic!("missing terminal proof")
    };
    let body = event.open(&origin.key.key).unwrap();
    assert_eq!(body.event, e.id);
    assert_eq!(body.account, place.account);
    let at = crate::history::now();
    assert!(!e.source.covers_closure(&replacement, &origin, at));
    assert!(
        !e.source
            .covers_closure(place, &keys[0].origin("example.net"), at)
    );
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
    let removal = kim.device.carry_batch(room, &base, by, true, |a, e| {
        e.source.covers_closure(a, &origin, at)
    })?;
    kim.commit(db, room, &live.key, &removal).await?;
    let clear = kim.state(server).await?.open(&origin.key.key).unwrap();
    assert!(!clear.held);
    assert_eq!(clear.position.epoch, before.position.epoch + 1);
    Ok(())
}
