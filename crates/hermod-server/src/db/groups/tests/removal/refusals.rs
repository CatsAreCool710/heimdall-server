use super::*;
use hermod_proto::{
    objects::Transfer, proposed::FailedRule, restart::AdmissionProof, wire::Request,
};

pub(super) async fn exercise(
    server: &AppState,
    room: &RoomKey,
    kim: &mut Member,
    bo: &Member,
    place: &Admission,
) -> anyhow::Result<()> {
    let db = &server.db;
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let by = live.member(&kim.session).unwrap();
    let base = Base {
        at: &live.at,
        occupied: &live.places,
        installed: Some(&live.key),
        previous: Some((&live.signed, &live.head)),
        channel: &live.head.channel,
    };
    sqlx::query("DELETE FROM group_replay")
        .execute(&db.pool)
        .await?;
    let Some(Event::Snapshot { snapshot, .. }) = db
        .group_snapshot(
            kim.user,
            &kim.session,
            &Request::Snapshot {
                position: live.at.clone(),
            },
        )
        .await?
    else {
        panic!("missing snapshot")
    };
    let ask = |leaf| Request::AdmissionProof {
        position: live.at.clone(),
        snapshot,
        leaf,
    };
    assert!(
        db.group_snapshot(kim.user, &kim.session, &ask(by.leaf))
            .await?
            .is_none()
    );
    assert!(
        db.group_snapshot(bo.user, &kim.session, &ask(place.leaf))
            .await?
            .is_none()
    );
    let Some(Event::Evidence { mut manifest }) = db
        .group_snapshot(kim.user, &kim.session, &ask(place.leaf))
        .await?
    else {
        panic!("missing self-join evidence")
    };
    assert_eq!(manifest.object, Object::AdmissionProof);
    assert_eq!(manifest.transfer, Transfer::Fetch { snapshot });
    let fetch = |m: &hermod_proto::objects::Manifest| Request::Fetch {
        manifest: m.clone(),
        index: 0,
    };
    let Some(Event::Part { part }) = db
        .group_snapshot(kim.user, &kim.session, &fetch(&manifest))
        .await?
    else {
        panic!("missing part")
    };
    assert!(manifest.matches(&part.bytes));
    manifest.transfer = Transfer::Submit;
    assert!(!manifest.valid());
    manifest.transfer = Transfer::Fetch {
        snapshot: Id::fresh(),
    };
    assert!(
        db.group_snapshot(kim.user, &kim.session, &fetch(&manifest))
            .await?
            .is_none()
    );
    let proof: AdmissionProof = serde_json::from_slice(&part.bytes)?;
    assert_eq!(room.admission_note(&base, place, &proof)?, b"admission");
    let report = kim
        .device
        .refuse_join(room, &base, by, place, &proof, FailedRule::Ticket)
        .unwrap();
    assert!(matches!(
        db.refused_admission(bo.user, &bo.session, &report).await?,
        Event::Refused {
            reason: Reason::Invalid,
            ..
        }
    ));
    assert!(matches!(
        db.refused_admission(bo.user, &kim.session, &report).await?,
        Event::Refused {
            reason: Reason::NoLongerMember,
            ..
        }
    ));
    for _ in 0..2 {
        assert!(
            matches!(db.refused_admission(kim.user,&kim.session,&report).await?,Event::Received{request} if request == report.digest())
        );
    }
    assert!(
        db.group_snapshot(kim.user, &kim.session, &fetch(&part.manifest))
            .await?
            .is_none()
    );
    let state = kim.state(server).await?;
    let held = state.open(&origin.key.key).unwrap();
    assert!(held.held);
    assert_eq!(held.position.revision, live.at.revision + 1);
    assert_eq!(held.proposals.len(), 1);
    assert_eq!(held.proposals[0].target.place, *place);
    let base = Base {
        at: &held.position,
        ..base
    };
    kim.device
        .synchronize(&base, &origin, &state, |_, _| false)?;
    assert!(
        kim.device
            .carry_batch(room, &base, by, true, |_, _| false)
            .is_err()
    );
    assert_eq!(kim.state(server).await?, state);
    let change = kim
        .device
        .carry_batch(room, &base, by, true, |target, evidence| {
            evidence
                .source
                .refusal_for(base.channel, target, by, &proof)
                .is_some_and(|r| r.rule == FailedRule::Ticket)
                && room.admission_note(&base, target, &proof).is_ok_and(|b| {
                    b == b"admission"
                        && serde_json::from_slice::<hermod_proto::JoinNote>(&b).is_err()
                })
        })?;
    kim.commit(db, room, &live.key, &change).await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM group_admissions WHERE join_proof IS NOT NULL"
        )
        .fetch_one(&db.pool)
        .await?,
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM removal_causes")
            .fetch_one(&db.pool)
            .await?,
        0
    );
    assert!(matches!(
        db.refused_admission(kim.user, &kim.session, &report)
            .await?,
        Event::Refused { .. }
    ));
    Ok(())
}
