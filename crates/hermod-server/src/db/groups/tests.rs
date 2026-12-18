use super::*;
use crate::{Config, keylog::KeyLog};
use hermod_e2ee::{AccountSecret, Device, RoomKey, round::Base};
use hermod_proto::{binding::Pending, keys::DeviceEntry};
use std::sync::Arc;

const HOST: &str = "example.org";

mod removal;

#[tokio::test]
async fn a_remote_directory_is_bound_to_the_home_and_one_lifetime() -> anyhow::Result<()> {
    use hermod_proto::binding::Account;
    let db = Db::open_in_memory().await?;
    let secret = AccountSecret::generate();
    let user = db.create_user("Ana", "a password").await?.id;
    db.set_identity(user, &secret.identity_info()).await?;
    let local = db.local_principal("ana@example.org", HOST).await?.unwrap();
    assert_eq!(
        db.federating_principal(user, &local.address, HOST).await?,
        Some(local.clone())
    );
    assert!(
        db.federating_principal(user + 1, &local.address, HOST)
            .await?
            .is_none()
    );
    let home = "hermod.test";
    let mut sam = Account {
        address: "sam@hermod.test".into(),
        identity: local.identity,
        incarnation: local.incarnation,
    };
    let sign = |v, key| {
        secret.sign_device_list(
            "sam@hermod.test",
            v,
            vec![DeviceEntry {
                device: "sam-device".into(),
                key: vec![key; 32],
            }],
        )
    };
    let first = sign(1, 1);
    assert!(!db.observe_remote_list(home, &sam, &first).await?);
    sam.incarnation = Id::fresh();
    assert!(!db.observe_remote_list(HOST, &sam, &first).await?);
    assert!(db.observe_remote_list(home, &sam, &first).await?);
    assert!(db.observe_remote_list(home, &sam, &first).await?);
    assert!(!db.observe_remote_list(home, &sam, &sign(1, 2)).await?);
    let latest = sign(2, 2);
    assert!(db.observe_remote_list(home, &sam, &latest).await?);
    assert!(!db.observe_remote_list(home, &sam, &first).await?);
    let mut alias = sam.clone();
    alias.incarnation = Id::fresh();
    assert!(!db.observe_remote_list(home, &alias, &latest).await?);
    alias = sam.clone();
    alias.identity[0] ^= 1;
    assert!(!db.observe_remote_list(home, &alias, &latest).await?);
    assert_eq!(
        lists::for_account(&mut *db.pool.acquire().await?, &sam).await?,
        Some(latest)
    );
    Ok(())
}

pub(in crate::db) use removal::{Moving, Occupants, occupy, public_candidate};

pub(in crate::db) async fn public_channel_head(
    conn: &mut SqliteConnection,
    room: &str,
) -> anyhow::Result<Channel> {
    Ok(live::Live::load(conn, room).await?.unwrap().head.channel)
}

#[tokio::test(flavor = "multi_thread")]
async fn public_start_requires_all_parts_and_rolls_back_with_its_receipt() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("start.db");
    let db = Db::open(&path).await?;
    let config = Arc::new(Config {
        domain: HOST.into(),
        ..Default::default()
    });
    let log = KeyLog::open(&db, &config).await?;
    let key = log.current_proposer().await?;
    let secret = AccountSecret::generate();
    let user = db.create_user("Kim", "a password").await?.id;
    let address = "kim@example.org";
    db.set_identity(user, &secret.identity_info()).await?;
    let who = db.local_principal(address, HOST).await?.unwrap();
    let mut device = Device::open(None).await?;
    device.bind(address).await?;
    device.set_secret(secret.clone()).await?;
    let mut sibling = Device::open(None).await?;
    sibling.bind(address).await?;
    sibling.set_secret(secret.clone()).await?;
    let list = secret.sign_device_list(
        address,
        1,
        vec![
            DeviceEntry {
                device: device.id().into(),
                key: device.device_key(),
            },
            DeviceEntry {
                device: sibling.id().into(),
                key: sibling.device_key(),
            },
        ],
    );
    assert!(db.set_device_list(user, 1, &list, 0, &[]).await?);
    let room = RoomKey::random();
    let auth = room.auth_key();
    let name = room.id();
    let group = device.fresh_group(&room, 1)?;
    let slot = device.enroll(&who, &group)?;
    let now = crate::history::now();
    let pending = Pending::issue(
        HOST.into(),
        HOST.into(),
        who.clone(),
        name.clone(),
        Id::fresh(),
        now,
    )
    .unwrap();
    let proof = slot.proof(&device, HOST, pending.challenge(), &list)?;
    let session = pending.accept(proof.clone(), &list, now).unwrap();
    let at = Position {
        group,
        epoch: 0,
        revision: 1,
        control_revision: 0,
    };
    let occupied = [slot.admission(0, Some(0))?];
    let channel = Channel {
        host: HOST.into(),
        creation: Id::fresh(),
        origin_hash: first_link(&name),
    };
    let base = Base {
        channel: &channel,
        at: &at,
        occupied: &occupied,
        installed: Some(&key),
        previous: None,
    };
    let draft = device.start_group(&room, &base, &slot)?;
    let m = draft.authorize(&device, &proof).unwrap();
    let other = sibling.fresh_group(&room, 1)?;
    let second = sibling.enroll(&who, &other)?;
    let challenge = Pending::issue(
        HOST.into(),
        HOST.into(),
        who,
        name.clone(),
        Id::fresh(),
        now,
    )
    .unwrap();
    let other_proof = second.proof(&sibling, HOST, challenge.challenge(), &list)?;
    let peer = challenge.accept(other_proof.clone(), &list, now).unwrap();
    let competing = sibling.start_group(
        &room,
        &Base {
            at: &Position {
                group: other,
                ..at.clone()
            },
            occupied: &[second.admission(0, Some(0))?],
            ..base
        },
        &second,
    )?;
    let lost = competing.authorize(&sibling, &other_proof).unwrap();
    let mut parts = draft.parts().collect::<Vec<_>>();
    let last = parts.pop().unwrap();
    for part in parts {
        assert!(matches!(
            db.stage_part(user, &session, part).await?,
            Some(Event::Received { .. })
        ));
    }
    assert!(matches!(
        db.group_submit(user, &session, &m, &auth, &key).await?,
        Some(Event::Refused {
            reason: Reason::MissingProof,
            ..
        })
    ));
    assert!(matches!(
        db.stage_part(user, &session, last).await?,
        Some(Event::Received { .. })
    ));
    assert!(
        db.group_submit(user, &session, &m, &[0; 32], &key)
            .await?
            .is_none()
    );
    sqlx::query(
        "CREATE TRIGGER fail_receipt BEFORE INSERT ON group_attempts BEGIN
        SELECT RAISE(ABORT,'test receipt failure'); END",
    )
    .execute(&db.pool)
    .await?;
    let failure = db
        .group_submit(user, &session, &m, &auth, &key)
        .await
        .err()
        .context("Missing receipt failure")?;
    assert!(
        failure.to_string().contains("test receipt failure"),
        "{failure}"
    );
    for table in [
        "rooms",
        "public_heads",
        "room_generations",
        "group_admissions",
        "group_replay",
        "group_attempts",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&db.pool)
                .await?,
            0
        );
    }
    sqlx::query("DROP TRIGGER fail_receipt")
        .execute(&db.pool)
        .await?;
    // A second import of this exact group also proves that OpenMLS
    // retained no partial state from the failed write.
    let Some(Event::Status { status }) = db.group_submit(user, &session, &m, &auth, &key).await?
    else {
        panic!("no published group")
    };
    assert!(status.answers(&m.attempt, m.digest()));
    assert_eq!(status.current.epoch, 1);
    assert_eq!(status.outcome, Outcome::Accepted);
    assert!(device.settle(&status)?);
    for part in competing.parts() {
        assert!(matches!(
            db.stage_part(user, &peer, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let Some(Event::Status { status: loser }) =
        db.group_submit(user, &peer, &lost, &auth, &key).await?
    else {
        panic!("lost competing start result")
    };
    assert!(loser.answers(&lost.attempt, lost.digest()));
    assert_eq!(loser.current, status.current);
    assert_eq!(loser.winner, Some(m.attempt.attempt));
    assert_eq!(
        loser.outcome,
        Outcome::Rejected {
            reason: Reason::Stale
        }
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM group_parts")
            .fetch_one(&db.pool)
            .await?,
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, Vec<u8>>("SELECT sealed_info FROM public_heads")
            .fetch_one(&db.pool)
            .await?,
        draft.object(Object::SealedInfo).unwrap()
    );
    assert_eq!(
        sqlx::query_scalar::<_, Vec<u8>>("SELECT change FROM group_replay")
            .fetch_one(&db.pool)
            .await?,
        draft.object(Object::Commit).unwrap()
    );
    drop(log);
    db.close().await;
    let db = Db::open(&path).await?;
    let reloaded = KeyLog::open(&db, &config).await?.current_proposer().await?;
    assert_eq!(reloaded, key);
    let Some(Event::Status {
        status: after_restart,
    }) = db
        .group_status(user, &peer, &lost.attempt, lost.digest())
        .await?
    else {
        panic!("missing competing start receipt after restart")
    };
    assert_eq!(after_restart, loser);
    assert!(sibling.settle(&after_restart)?);
    assert!(sibling.draft(&name)?.is_none());
    let current = Current {
        at: &status.current,
        occupied: &occupied,
        installed: Some(&key),
    };
    let mut conn = db.pool.acquire().await?;
    let observer = Observer::load(&Storage::new(&mut conn), &current)?;
    assert!(!observer.tree()?.is_empty());
    drop(conn);
    for reply in [
        db.group_status(user, &session, &m.attempt, m.digest())
            .await?,
        db.group_submit(user, &session, &m, &auth, &key).await?,
    ] {
        assert!(matches!(reply,Some(Event::Status{status:s}) if s==status))
    }
    assert!(
        db.group_status(user, &session, &m.attempt, Digest([0; 32]))
            .await
            .is_err()
    );
    // No second journal through which an unsigned change could advance the room.
    assert!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='room_commits')"
        )
        .fetch_one(&db.pool)
        .await?
    );
    assert_eq!(db.room_epoch(&name).await?, Some(1));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM group_replay")
            .fetch_one(&db.pool)
            .await?,
        1
    );
    let server = crate::AppState::open(config, db.clone(), false).await?;
    let Some(Event::State { state }) = server.group_state(user, &session).await? else {
        panic!("missing state")
    };
    let Some(Event::State { state: again }) = server.group_state(user, &session).await? else {
        panic!("missing retry")
    };
    assert_eq!(state, again);
    use hermod_proto::{
        objects::{Assembly, Manifest},
        wire::Request,
    };
    let request = Request::Snapshot {
        position: status.current.clone(),
    };
    let Some(Event::Snapshot {
        position,
        snapshot,
        tree,
        sealed_info,
        head,
        signer_leaf,
    }) = db.group_snapshot(user, &session, &request).await?
    else {
        panic!("missing snapshot")
    };
    assert_eq!(position, status.current);
    assert_eq!(signer_leaf, 0);
    assert_eq!(head, *draft.head());
    let Some(Event::Admissions { page }) = db
        .group_snapshot(
            user,
            &session,
            &Request::Admissions {
                position: position.clone(),
                snapshot,
                after: None,
            },
        )
        .await?
    else {
        panic!("missing places")
    };
    assert!(page.answers(&position, snapshot, None));
    assert_eq!(page.places, occupied);
    assert!(!page.more);
    let fetch = async |manifest: &Manifest| -> anyhow::Result<Vec<u8>> {
        let mut a = Assembly::new(manifest.clone(), snapshot, now)?;
        for index in 0..manifest.count {
            let Some(Event::Part { part }) = db
                .group_snapshot(
                    user,
                    &session,
                    &Request::Fetch {
                        manifest: manifest.clone(),
                        index,
                    },
                )
                .await?
            else {
                panic!("missing part")
            };
            a.put(snapshot, part, now)?;
        }
        Ok(a.finish(now)?)
    };
    assert_eq!(fetch(&tree).await?, observer.tree()?);
    assert_eq!(
        fetch(&sealed_info).await?,
        draft.object(Object::SealedInfo).unwrap()
    );
    let Some(Event::Commit {
        record,
        head: replayed,
    }) = db
        .group_snapshot(
            user,
            &session,
            &Request::Replay {
                snapshot,
                position: position.clone(),
                after: 0,
            },
        )
        .await?
    else {
        panic!("missing replay")
    };
    assert_eq!(head, replayed);
    assert_eq!(
        fetch(&record.fetch(Object::Commit).unwrap()).await?,
        draft.object(Object::Commit).unwrap()
    );
    assert!(record.fetch(Object::InitialInfo).is_none());
    let evidence: hermod_proto::proposed::ReplayEvidence =
        serde_json::from_slice(&fetch(&record.replay).await?)?;
    assert_eq!(evidence.actor, occupied[0]);
    assert_eq!(evidence.installed, Some(key.clone()));
    assert!(evidence.proposals.is_empty());
    let mut wrong = tree.as_ref().clone();
    wrong.digest = Digest([1; 32]);
    assert!(
        db.group_snapshot(
            user,
            &session,
            &Request::Fetch {
                manifest: wrong,
                index: 0
            }
        )
        .await?
        .is_none()
    );
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let first = draft.head().open(&occupied[0].device_key).unwrap();
    let base = Base {
        channel: &channel,
        at: &status.current,
        occupied: &occupied,
        installed: Some(&key),
        previous: Some((draft.head(), &first)),
    };
    device.synchronize(&base, &origin, &state, |_, _| false)?;
    use hermod_e2ee::admission::{Gate, Review};
    assert_eq!(
        device.review(&base, true, |_| Review::Authorized(&list))?,
        Gate::Released
    );
    let request = db
        .report_snapshot(user, &session, &position, snapshot)
        .await?;
    assert!(
        matches!(request,Some(Event::RefreshInfo{snapshot:s,context,tree,..}) if s==snapshot&&context==first.context&&tree==first.tree)
    );
    assert!(
        db.report_snapshot(user, &session, &position, snapshot)
            .await?
            .is_none()
    );
    assert!(db.can_refresh(user, &session, &position).await?);
    let repair = device.repair_info(&room, &base, &occupied[0], snapshot)?;
    let fix = repair.authorize(&device, &proof).unwrap();
    for part in repair.parts() {
        assert_eq!(part.manifest.object, Object::SealedInfo);
        assert!(matches!(
            db.stage_part(user, &session, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let result = db.group_submit(user, &session, &fix, &auth, &key).await?;
    assert!(db.group_submit(user, &session, &fix, &auth, &key).await? == result);
    let Some(Event::Status { status: fixed }) = result else {
        panic!("repair lost")
    };
    assert_eq!(fixed.current, position);
    assert_eq!(fixed.outcome, Outcome::Accepted);
    assert!(device.settle(&fixed)?);
    let Some(Event::Snapshot {
        snapshot: new_id,
        head: new_head,
        tree: new_tree,
        sealed_info: new_info,
        ..
    }) = db
        .group_snapshot(
            user,
            &session,
            &Request::Snapshot {
                position: position.clone(),
            },
        )
        .await?
    else {
        panic!("no repaired head")
    };
    assert_ne!(snapshot, new_id);
    assert_eq!(new_head, head);
    assert_eq!(new_tree.digest, tree.digest);
    assert!(new_info.matches(repair.object(Object::SealedInfo).unwrap()));
    assert!(
        db.report_snapshot(user, &session, &position, snapshot)
            .await?
            .is_none()
    );
    assert!(
        db.group_snapshot(
            user,
            &session,
            &Request::Fetch {
                manifest: tree.as_ref().clone(),
                index: 0
            }
        )
        .await?
        .is_none()
    );
    let snapshot = new_id;
    let tree = new_tree;
    device.synchronize(&base, &origin, &state, |_, _| false)?;
    let renewal = device.renew_group(&room, &base, &occupied[0])?;
    for part in renewal.parts() {
        assert!(matches!(
            db.stage_part(user, &session, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let change = renewal.authorize(&device, &proof).unwrap();
    let Some(Event::Status { status: second }) = db
        .group_submit(user, &session, &change, &auth, &key)
        .await?
    else {
        panic!("renewal rejected")
    };
    assert!(device.settle(&second)?);
    assert_eq!(second.current.epoch, 2);
    assert!(
        db.group_snapshot(
            user,
            &session,
            &Request::Fetch {
                manifest: *tree,
                index: 0
            }
        )
        .await?
        .is_none()
    );
    assert!(
        db.group_snapshot(
            user,
            &session,
            &Request::Admissions {
                position,
                snapshot,
                after: None
            }
        )
        .await?
        .is_none()
    );
    let current = live::Live::load(&mut *db.pool.acquire().await?, &name)
        .await?
        .unwrap();
    assert_eq!(current.places, occupied);
    assert_eq!(current.signed, *renewal.head());
    let Some(Event::State { state: clear }) = server.group_state(user, &session).await? else {
        panic!("missing renewed state")
    };
    assert!(!clear.open(&origin.key.key).unwrap().held);
    let renewed = Base {
        channel: &channel,
        at: &current.at,
        occupied: &current.places,
        installed: Some(&key),
        previous: Some((&current.signed, &current.head)),
    };
    device.synchronize(&renewed, &origin, &clear, |_, _| false)?;
    let late = device.renew_group(&room, &renewed, &occupied[0])?;
    for part in late.parts() {
        assert!(matches!(
            db.stage_part(user, &session, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let pending = late.authorize(&device, &proof).unwrap();
    let leave = device.depart(&occupied[0]).unwrap();
    assert!(matches!(
        db.departure(&occupied[0], leave, user, HOST).await?,
        Some(Event::Received { .. })
    ));
    let Some(Event::State { state: held }) = server.group_state(user, &session).await? else {
        panic!("missing hold")
    };
    let held = held.open(&origin.key.key).unwrap();
    assert!(held.held);
    assert_eq!(held.proposals.len(), 1);
    assert_eq!(held.proposals[0].target.place, occupied[0]);
    assert_eq!(held.position.epoch, second.current.epoch);
    assert_eq!(held.position.revision, second.current.revision + 1);
    let Some(Event::Status { status: rejected }) = db
        .group_submit(user, &session, &pending, &auth, &key)
        .await?
    else {
        panic!("missing stale outcome")
    };
    assert_eq!(rejected.current, held.position);
    assert_eq!(
        rejected.outcome,
        Outcome::Rejected {
            reason: Reason::Stale
        }
    );
    assert!(device.settle(&rejected)?);
    assert!(
        matches!(db.group_status(user,&session,late.attempt(),late.submission()).await?,
        Some(Event::Status{status:s}) if s==rejected)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM group_replay")
            .fetch_one(&db.pool)
            .await?,
        2
    );
    Ok(())
}
