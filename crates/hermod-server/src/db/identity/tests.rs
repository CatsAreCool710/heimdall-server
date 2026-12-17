use super::*;
use hermod_e2ee::AccountSecret;
use hermod_proto::{
    control::{rules_hash, transfer::Carried},
    identity::{Continuation, Renewal},
    keys::DeviceEntry,
};
const HOST: &str = "example.org";
const DEVICE: &str = "replacement_phone";

pub(in crate::db) async fn prepare<'a>(
    state: &AppState,
    name: &'a str,
    previous: Option<&AccountSecret>,
    next: &AccountSecret,
) -> anyhow::Result<(Session<'a>, Review, Replace, Vec<Continuation>)> {
    let db = &state.db;
    let user = db.find_user(name).await?.unwrap();
    assert!(db.register_device(DEVICE, user.id, None, true).await?);
    let session = Session {
        fresh: Some(crate::db::deletion::Fresh::password(user.auth_generation)),
        staff_login: Id::fresh(),
        conn: 1,
        user_id: user.id,
        addr: "127.0.0.1",
        name,
        device_token: None,
        key_device: Some(DEVICE),
        may_admin: false,
        first_party: true,
    };
    let mode = if previous.is_some() {
        Mode::Linked
    } else {
        Mode::StartOver
    };
    let review = db
        .identity_review(&session, HOST, mode, Id::fresh())
        .await?;
    let address = &review.account.address;
    let entry = DeviceEntry {
        device: DEVICE.into(),
        key: vec![9; 32],
    };
    let certificate = next.certify(address, DEVICE, &entry.key);
    let first = next.sign_device_list(address, review.version + 1, vec![entry]);
    let proof = next.confirm_identity(&review, &first, previous).unwrap();
    let mut holdings = Vec::new();
    if let Some(old) = previous {
        for effect in &review.holdings {
            let room:String=sqlx::query_scalar("SELECT c.room_id FROM channels c JOIN channel_owners o ON o.channel=c.id WHERE o.holding=?")
                .bind(effect.holding.0.as_slice()).fetch_one(&db.pool).await?;
            let staff = db.channel_by_room(&room).await?.unwrap().1.unwrap();
            let admins = staff.admins(None).unwrap();
            let mut roles = admins.roster.admins.clone();
            roles
                .iter_mut()
                .find(|a| a.key == old.identity_key())
                .unwrap()
                .key = next.identity_key();
            let roster = old.sign_roster(&admins.next().unwrap().roster(roles));
            let rules = staff.rules_for(&room, None).map(|mut p| {
                p.roster += 1;
                next.sign_policy(&p)
            });
            let approval = old
                .renew_ownership(&Renewal {
                    consent: proof.consent.digest(),
                    holding: effect.holding,
                    authority: effect.authority.clone(),
                    roster: Digest(roster.hash()),
                    rules: rules.as_ref().map(rules_hash),
                })
                .unwrap();
            holdings.push(Continuation {
                approval,
                next: Carried { roster, rules },
            });
        }
    }
    Ok((
        session,
        review,
        Replace {
            proof,
            identity: next.identity_info(),
            first,
            certificate,
        },
        holdings,
    ))
}

pub(in crate::db) async fn replace(
    state: &AppState,
    name: &str,
    previous: Option<&AccountSecret>,
) -> anyhow::Result<AccountSecret> {
    let next = AccountSecret::generate();
    let (session, review, request, holdings) = prepare(state, name, previous, &next).await?;
    for continuation in &holdings {
        let approval = Box::pin(state.db.stage_identity(
            &session,
            HOST,
            &request.proof,
            continuation,
        ))
        .await?;
        assert_eq!(approval, continuation.approval.digest());
    }
    let db = &state.db;
    let old = &review.account;
    let result = Box::pin(state.key_log.change_identity(&session, &request)).await?;
    let receipt = result.deliver(state);
    let consent = request.proof.consent.digest();
    assert_eq!(
        db.identity_receipt(session.user_id, HOST, review.operation, consent)
            .await?,
        receipt
    );
    assert!(
        db.identity_receipt(session.user_id, HOST, Id::fresh(), consent)
            .await
            .is_err()
    );
    assert!(
        Box::pin(state.key_log.change_identity(&session, &request))
            .await
            .is_err()
    );
    let current = db.local_principal(&old.address, HOST).await?.unwrap();
    assert_eq!(current.incarnation, old.incarnation);
    assert_eq!(current.identity.as_slice(), next.identity_key());
    let version = review.version + 2;
    let newer = next.sign_device_list(
        &old.address,
        version,
        vec![DeviceEntry {
            device: DEVICE.into(),
            key: vec![9; 32],
        }],
    );
    assert!(
        state
            .key_log
            .set_device_list(session.user_id, name, version, &newer)
            .await?
    );
    Ok(next)
}

#[tokio::test]
async fn identity_change_preserves_standing_and_rejects_old_keys_even_after_reopening()
-> anyhow::Result<()> {
    use std::sync::Arc;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("keys.db");
    let db = Db::open(&path).await?;
    let config = Arc::new(crate::Config {
        domain: HOST.into(),
        ..Default::default()
    });
    let state = AppState::open(config.clone(), db.clone(), false).await?;
    let user = db.create_user("sam", "a password").await?;
    let old = AccountSecret::generate();
    db.set_identity(user.id, &old.identity_info()).await?;
    for frozen in [true, false] {
        assert!(
            db.set_disabled(crate::db::RestrictionBy::operator(&config), "sam", frozen)
                .await?
        );
    }
    let next = AccountSecret::generate();
    let (session, review, request, _) = prepare(&state, "sam", None, &next).await?;
    let consent = request.proof.consent.digest();
    let stale = Session {
        fresh: None,
        ..session
    };
    assert!(
        state
            .key_log
            .change_identity(&stale, &request)
            .await
            .is_err()
    );
    let wrong = Session {
        fresh: Some(crate::db::deletion::Fresh::password(user.auth_generation)),
        ..session
    };
    assert!(
        state
            .key_log
            .change_identity(&wrong, &request)
            .await
            .is_err()
    );
    sqlx::query("CREATE TRIGGER abort_keys BEFORE INSERT ON key_log BEGIN SELECT RAISE(ABORT,'test rollback'); END").execute(&db.pool).await?;
    assert!(
        state
            .key_log
            .change_identity(&session, &request)
            .await
            .is_err()
    );
    assert_eq!(db.identity(user.id).await?, Some(old.identity_info()));
    assert!(
        db.identity_receipt(user.id, HOST, review.operation, consent)
            .await
            .is_err()
    );
    sqlx::query("DROP TRIGGER abort_keys")
        .execute(&db.pool)
        .await?;
    let event = state
        .key_log
        .change_identity(&session, &request)
        .await?
        .event;
    drop(state);
    db.close().await;
    let db = Db::open(&path).await?;
    let state = AppState::open(config.clone(), db.clone(), false).await?;
    assert_eq!(
        db.identity_receipt(user.id, HOST, review.operation, consent)
            .await?,
        event
    );
    let (session, _, rollback, _) = prepare(&state, "sam", Some(&next), &old).await?;
    assert!(
        state
            .key_log
            .change_identity(&session, &rollback)
            .await
            .is_err()
    );
    db.operator_closure(user.id, &config).await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM signed_standing")
            .fetch_one(&db.pool)
            .await?,
        4
    );
    let reused = db.create_user("sam", "another password").await?;
    assert!(
        db.identity_receipt(reused.id, HOST, review.operation, consent)
            .await
            .is_err()
    );
    Ok(())
}
