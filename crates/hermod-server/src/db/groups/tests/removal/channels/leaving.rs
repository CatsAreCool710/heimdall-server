use super::*;
use hermod_proto::control::{
    Change as OwnerAction, OwnerChange,
    leave::{Agreement, Deletion, FRESH_SECONDS, LeaveInfo},
};

async fn info(db: &Db, m: &Member, at: &Position) -> anyhow::Result<LeaveInfo> {
    let Some(Event::LeaveInfo { page }) = db.leave_info(m.user, &m.session, at, None).await? else {
        panic!("no leave view")
    };
    Ok(*page)
}

#[tokio::test(flavor = "multi_thread")]
async fn last_member_confirmation_expires_on_a_membership_change_even_when_counts_return()
-> anyhow::Result<()> {
    let Started {
        server,
        kim,
        bo,
        room,
        at,
        ..
    } = channel_room("bo", true, true).await?;
    let db = &server.db;
    assert!(
        db.leave_info(bo.user, &bo.session, &at, None)
            .await?
            .is_none()
    );
    assert_eq!(
        db.acknowledge_place(kim.user, &kim.session).await?,
        Some(at.epoch)
    );
    let first = info(db, &kim, &at).await?.observed;
    assert_eq!(first.agreement, Agreement::Current);
    assert_eq!((first.accounts, first.leaves), (1, 1));
    let Some(Event::Ownership { view }) = db.owner_view(kim.user, &kim.session, None, None).await?
    else {
        panic!("no Owner")
    };
    let sign = |observed| {
        kim.secret
            .sign_owner_change(&OwnerChange {
                assignment: view.assignment.clone(),
                actor: view.assignment.owner.clone(),
                authority: view.head.clone(),
                operation: Id::fresh(),
                change: OwnerAction::DeleteChannel {
                    confirmed: true,
                    scope: Deletion::Last {
                        observed: Box::new(observed),
                    },
                },
            })
            .unwrap()
    };
    let name = room.id();
    let end = async |proof: &Signed<OwnerChange>| {
        db.end_by_owner(&server, kim.user, &kim.session, &name, proof)
            .await
    };
    let before = sign(first.clone());
    sqlx::query("INSERT INTO channel_members(room,user_id,last_open) VALUES(?,?,unixepoch())")
        .bind(&name)
        .bind(bo.user)
        .execute(&db.pool)
        .await?;
    let disputed = info(db, &kim, &at).await?.observed;
    assert_eq!(disputed.agreement, Agreement::Disputed);
    assert!(!Box::pin(end(&before)).await?);
    sqlx::query("DELETE FROM channel_members WHERE room=? AND user_id=?")
        .bind(&name)
        .bind(bo.user)
        .execute(&db.pool)
        .await?;
    let fresh = info(db, &kim, &at).await?.observed;
    assert!(fresh.version > first.version);
    assert_eq!(fresh.agreement, Agreement::Current);
    assert!(!Box::pin(end(&before)).await?);
    let mut expired = fresh.clone();
    expired.checked_at -= FRESH_SECONDS;
    assert!(!Box::pin(end(&sign(expired))).await?);
    let mut stale = at.clone();
    stale.revision += 1;
    assert!(
        db.leave_info(kim.user, &kim.session, &stale, None)
            .await?
            .is_none()
    );
    assert!(db.channel_by_room(&name).await?.is_some());
    let current = sign(fresh);
    assert!(Box::pin(end(&current)).await?);
    assert!(Box::pin(end(&current)).await?);
    assert!(db.channel_by_room(&name).await?.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_join_prevents_a_last_member_decision_and_only_an_owner_gets_names()
-> anyhow::Result<()> {
    let (server, room, kim, bo, place) = joined_public("bo").await?;
    let db = &server.db;
    let current = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let at = &current.at;
    assert_eq!(
        db.acknowledge_place(kim.user, &kim.session).await?,
        Some(at.epoch)
    );
    let pending = info(db, &kim, at).await?;
    assert_eq!(pending.observed.agreement, Agreement::Pending);
    assert!(pending.candidates.is_empty());
    assert_eq!(
        db.acknowledge_place(bo.user, &bo.session).await?,
        Some(at.epoch)
    );
    let ready = info(db, &kim, at).await?;
    assert_eq!(ready.observed.agreement, Agreement::Current);
    assert_eq!((ready.observed.accounts, ready.observed.leaves), (2, 2));
    assert_eq!(ready.candidates, [place.account]);
    assert!(info(db, &bo, at).await?.candidates.is_empty());
    Ok(())
}
