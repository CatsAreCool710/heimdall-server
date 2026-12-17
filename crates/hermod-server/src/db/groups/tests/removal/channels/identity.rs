use super::*;
use crate::db::identity::tests::{prepare, replace};

#[tokio::test(flavor = "multi_thread")]
async fn identity_change_holds_every_old_admission_until_verified_removal_and_replay()
-> anyhow::Result<()> {
    let (server, room, mut kim, mut bo, place) = joined_public("bo").await?;
    let db = &server.db;
    let permit = db
        .send_permit(&room.id(), kim.user, Some(&kim.session), None)
        .await?
        .unwrap();
    let next = Box::pin(replace(&server, "bo", Some(&bo.secret))).await?;
    assert!(permit.send(|| ()).is_none());
    assert!(
        db.send_permit(&room.id(), kim.user, Some(&kim.session), None)
            .await?
            .is_none()
    );
    assert!(server.group_state(bo.user, &bo.session).await?.is_none());
    let at = crate::history::now();
    let keys = crate::federation::keys::published(db, at).await?;
    let origin = keys[0].origin(HOST);
    let signed = kim.state(&server).await?;
    let batch = signed.open(&origin.key.key).unwrap();
    assert!(batch.held);
    assert_eq!(batch.proposals.len(), 1);
    assert_eq!(batch.proposals[0].target.place, place);
    let source = &batch.available[0].source;
    assert!(source.covers_retirement(&place, &origin, at));
    assert!(!source.covers_closure(&place, &origin, at));
    let mut other = place.clone();
    other.account.identity = next.identity_key().try_into().unwrap();
    assert!(!source.covers_retirement(&other, &origin, at));
    // Closing the new identity cannot replace the old admission proof.
    db.operator_closure(bo.user, &server.config).await?;
    assert_eq!(
        kim.state(&server).await?.open(&origin.key.key).unwrap(),
        batch
    );
    let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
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
    let removal = kim.device.carry_batch(
        &room,
        &base,
        live.member(&kim.session).unwrap(),
        true,
        |a, e| e.source.covers_retirement(a, &origin, at),
    )?;
    let current = kim.commit(db, &room, &live.key, &removal).await?;
    let saved: Vec<u8> = sqlx::query_scalar("SELECT evidence FROM group_replay WHERE epoch=?")
        .bind(i64::try_from(current.epoch)?)
        .fetch_one(&db.pool)
        .await?;
    let replay: replay::Saved = serde_json::from_slice(&saved)?;
    assert_eq!(replay.evidence.proposals, batch.proposals);
    assert_eq!(
        bo.device.receive_change(
            &room,
            &base,
            &delivery(&removal, &replay.evidence.proposals),
            |a, e| {
                assert!(e.source.covers_retirement(a, &origin, at));
                Judgment::Supported
            }
        )?,
        Applied::Removed
    );
    assert!(
        db.send_permit(&room.id(), kim.user, Some(&kim.session), None)
            .await?
            .is_some()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_continuation_requires_the_current_owner_and_unchanged_bans() -> anyhow::Result<()>
{
    let Started {
        server, kim, room, ..
    } = channel_room("bo", true, true).await?;
    let db = &server.db;
    let new = AccountSecret::generate();
    let (session, review, change, approvals) =
        prepare(&server, "kim", Some(&kim.secret), &new).await?;
    assert_eq!(review.holdings.len(), 1);
    let good = &approvals[0];
    let mut bad = good.clone();
    bad.next.rules.as_mut().unwrap().signature[0] ^= 1;
    assert!(
        Box::pin(db.stage_identity(&session, HOST, &change.proof, &bad))
            .await
            .is_err()
    );
    assert!(
        Box::pin(server.key_log.change_identity(&session, &change))
            .await
            .is_err()
    );
    let upload = || Box::pin(db.stage_identity(&session, HOST, &change.proof, good));
    let receipt = upload().await?;
    assert_eq!(receipt, good.approval.digest());
    assert_eq!(upload().await?, receipt);
    assert!(
        Box::pin(db.stage_identity(&session, HOST, &change.proof, &bad))
            .await
            .is_err()
    );
    let stored: Vec<u8> = sqlx::query_scalar("SELECT continuation FROM identity_staging")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(stored, serde_json::to_vec(good)?);
    // A damaged upload cannot become authority even after staging.
    sqlx::query("UPDATE identity_staging SET continuation=?")
        .bind(serde_json::to_vec(&bad)?)
        .execute(&db.pool)
        .await?;
    assert!(
        Box::pin(server.key_log.change_identity(&session, &change))
            .await
            .is_err()
    );
    assert!(upload().await.is_err());
    sqlx::query("UPDATE identity_staging SET continuation=?,expires=0")
        .bind(stored)
        .execute(&db.pool)
        .await?;
    assert!(
        Box::pin(server.key_log.change_identity(&session, &change))
            .await
            .is_err()
    );
    db.sweep().await?;
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM identity_staging")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(remaining, 0);
    assert_eq!(upload().await?, receipt);
    assert_eq!(
        db.identity(kim.user).await?,
        Some(kim.secret.identity_info())
    );
    let new = Box::pin(replace(&server, "kim", Some(&kim.secret))).await?;
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM identity_staging")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(remaining, 0);
    db.reconcile_authority(HOST).await?;
    let state = db.channel_by_room(&room.id()).await?.unwrap().1.unwrap();
    assert_eq!(
        state.admins(None).unwrap().roster.admins[0].key,
        new.identity_key()
    );
    assert!(
        !state
            .rules_for(&room.id(), None)
            .unwrap()
            .allows("sam@example.net")
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM channel_owners WHERE active")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(count, 1);
    db.operator_closure(kim.user, &server.config).await?;
    assert!(db.channel_by_room(&room.id()).await?.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_loss_without_a_successor_ends_the_last_holding_only_on_confirmation()
-> anyhow::Result<()> {
    for private in [true, false] {
        let Started {
            server, room, kim, ..
        } = channel_room("bo", true, private).await?;
        let db = &server.db;
        let next = AccountSecret::generate();
        let (session, review, request, _) = prepare(&server, "kim", None, &next).await?;
        assert_eq!(
            review.holdings[0].outcome,
            hermod_proto::identity::Outcome::Delete
        );
        assert!(db.channel_by_room(&room.id()).await?.is_some());
        Box::pin(server.key_log.change_identity(&session, &request))
            .await?
            .deliver(&server);
        assert!(db.channel_by_room(&room.id()).await?.is_none());
        assert_eq!(db.identity(kim.user).await?, Some(next.identity_info()));
    }
    Ok(())
}
