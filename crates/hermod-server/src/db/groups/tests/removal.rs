use super::*;
mod channels;
pub(in crate::db) use channels::{Moving, Occupants, occupy, public_candidate};
mod closure;
mod contacts;
mod inactivity;
mod nominations;
mod refusals;
use crate::AppState;
use hermod_e2ee::{
    Applied,
    membership::Enrollment,
    replay::{Delivery, Judgment},
    round::{Draft, Join, Snapshot},
};
use hermod_proto::{
    binding::{Group, Proof},
    proposed::{Proposed, State},
};

struct Member {
    secret: AccountSecret,
    user: i64,
    slot: Enrollment,
    device: Device,
    proof: Proof,
    session: Session,
}

impl Member {
    async fn new(db: &Db, group: &Group, name: &str) -> anyhow::Result<Self> {
        let address = format!("{name}@{HOST}");
        let secret = AccountSecret::generate();
        let user = db.create_user(name, "a password").await?.id;
        db.set_identity(user, &secret.identity_info()).await?;
        Self::enroll_device(db, group, user, secret, &address).await
    }

    async fn enroll_device(
        db: &Db,
        group: &Group,
        user: i64,
        secret: AccountSecret,
        address: &str,
    ) -> anyhow::Result<Self> {
        let who = db.local_principal(address, HOST).await?.unwrap();
        let mut device = Device::open(None).await?;
        device.bind(address).await?;
        device.set_secret(secret.clone()).await?;
        let (version, mut devices) = match db.device_list(user).await? {
            Some(list) => {
                let old = list.open(&secret.identity_key()).unwrap();
                (old.version + 1, old.devices)
            }
            None => (1, vec![]),
        };
        devices.push(DeviceEntry {
            device: device.id().into(),
            key: device.device_key(),
        });
        let list = secret.sign_device_list(address, version, devices);
        assert!(db.set_device_list(user, version, &list, 0, &[]).await?);
        let slot = device.enroll(&who, group)?;
        let (proof, session) = Self::bind(&slot, &device, who, &group.room, &list)?;
        Ok(Self {
            secret,
            user,
            slot,
            device,
            proof,
            session,
        })
    }

    fn bind(
        slot: &Enrollment,
        device: &Device,
        who: hermod_proto::binding::Account,
        room: &str,
        list: &hermod_proto::keys::SignedDeviceList,
    ) -> anyhow::Result<(Proof, Session)> {
        let now = crate::history::now();
        let pending =
            Pending::issue(HOST.into(), HOST.into(), who, room.into(), Id::fresh(), now).unwrap();
        let proof = slot.proof(device, HOST, pending.challenge(), list)?;
        let session = pending.accept(proof.clone(), list, now).unwrap();
        Ok((proof, session))
    }

    async fn commit(
        &mut self,
        db: &Db,
        room: &RoomKey,
        key: &Proposer,
        draft: &Draft,
    ) -> anyhow::Result<Position> {
        for part in draft.parts() {
            assert!(matches!(
                db.stage_part(self.user, &self.session, part).await?,
                Some(Event::Received { .. })
            ));
        }
        let m = draft.authorize(&self.device, &self.proof).unwrap();
        let result = db
            .group_submit(self.user, &self.session, &m, &room.auth_key(), key)
            .await?;
        let Some(Event::Status { status }) = result else {
            panic!("missing status for {:?}", m.attempt.operation)
        };
        assert_eq!(status.outcome, Outcome::Accepted);
        assert!(self.device.settle(&status)?);
        Ok(status.current)
    }

    async fn state(&self, server: &AppState) -> anyhow::Result<Signed<State>> {
        let Some(Event::State { state }) = server.group_state(self.user, &self.session).await?
        else {
            panic!("no signed state")
        };
        Ok(state)
    }
}

fn delivery<'a>(draft: &'a Draft, proposals: &'a [Proposed]) -> Delivery<'a> {
    Delivery {
        attempt: draft.attempt(),
        actor: draft.actor(),
        head: draft.head(),
        wire: draft.object(Object::Commit).unwrap(),
        sealed_join: draft.object(Object::SealedJoin),
        proposals,
        replacement: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_departure_is_durable_exact_and_carried_by_another_member() -> anyhow::Result<()> {
    // Drop the MLS and replay futures before starting a second
    // account transaction on the same file.
    let left = Box::pin(exercise(Scenario::Departure)).await?.unwrap();
    let db = &left.server.db;
    sqlx::query("DELETE FROM group_replay WHERE room=?")
        .bind(&left.room)
        .execute(&db.pool)
        .await?;
    db.begin_settlement(left.bo, HOST).await?;
    db.erase_settled(left.bo, &left.server.config).await?;
    assert!(db.room_epoch(&left.room).await?.is_none());
    assert!(db.next_notice(left.kim, None).await?.is_some());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM room_items WHERE room=?")
            .bind(&left.room)
            .fetch_one(&db.pool)
            .await?,
        0
    );
    db.close().await;
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn ordinary_rotation_preserves_previously_signed_removes_until_the_settings_commit()
-> anyhow::Result<()> {
    assert!(exercise(Scenario::Rotate).await?.is_none());
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn revocation_invalidates_pending_references_and_reissues_the_same_cause()
-> anyhow::Result<()> {
    assert!(exercise(Scenario::Revoke).await?.is_none());
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn refused_admission_survives_a_replay_gap_and_needs_an_independent_check()
-> anyhow::Result<()> {
    assert!(exercise(Scenario::Refusal).await?.is_none());
    Ok(())
}
#[tokio::test(flavor = "multi_thread")]
async fn renewal_invalidates_an_idle_scan_and_a_signed_interval_needs_corroboration()
-> anyhow::Result<()> {
    assert!(exercise(Scenario::Idle).await?.is_none());
    Ok(())
}
enum Scenario {
    Idle,
    Departure,
    Rotate,
    Revoke,
    Refusal,
}
struct Departed {
    server: AppState,
    room: String,
    kim: i64,
    bo: i64,
    _dir: tempfile::TempDir,
}
async fn exercise(scenario: Scenario) -> anyhow::Result<Option<Departed>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("depart.db");
    let config = Arc::new(Config {
        domain: HOST.into(),
        ..Default::default()
    });
    let db = Db::open(&path).await?;
    let server = AppState::open(config.clone(), db.clone(), false).await?;
    let key = server.key_log.current_proposer().await?;
    let room = RoomKey::random();
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let mut kim = Member::new(&db, &group, "kim").await?;
    let mut bo = Member::new(&db, &group, "bo").await?;
    let channel = Channel {
        host: HOST.into(),
        creation: Id::fresh(),
        origin_hash: first_link(&group.room),
    };
    let at = Position {
        group,
        epoch: 0,
        revision: 1,
        control_revision: 0,
    };
    let first = [kim.slot.admission(0, Some(0))?];
    let base = Base {
        channel: &channel,
        at: &at,
        occupied: &first,
        installed: Some(&key),
        previous: None,
    };
    let start = kim.device.start_group(&room, &base, &kim.slot)?;
    let at = kim.commit(&db, &room, &key, &start).await?;
    contacts::confirm(&server, &kim, &bo, &channel, &at).await?;
    let before = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &at,
        previous: Some((&before.signed, &before.head)),
        ..base
    };
    let state = bo.state(&server).await?;
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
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
    let rotation = match scenario {
        Scenario::Departure => None,
        Scenario::Rotate => Some(false),
        Scenario::Revoke => Some(true),
        Scenario::Refusal => {
            return refusals::exercise(&server, &room, &mut kim, &bo, place)
                .await
                .map(|_| None);
        }
        Scenario::Idle => {
            return inactivity::exercise(&server, &room, &mut kim, &mut bo, place)
                .await
                .map(|_| None);
        }
    };
    let signed = bo.device.depart(place).unwrap();
    // Login, device signature and the full occupied place must all agree.
    assert!(
        db.departure(place, signed.clone(), kim.user, HOST)
            .await?
            .is_none()
    );
    assert!(
        db.departure(&first[0], signed.clone(), bo.user, HOST)
            .await?
            .is_none()
    );
    let mut other = place.clone();
    other.admitted = Some(0);
    assert!(
        db.departure(&other, signed.clone(), bo.user, HOST)
            .await?
            .is_none()
    );
    let before = kim.state(&server).await?.open(&origin.key.key).unwrap();
    assert_eq!(before.position, at);
    assert!(!before.held);
    let history = if rotation.is_none() {
        use hermod_e2ee::admission::{Gate, Review};
        let group = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
            .await?
            .unwrap();
        let joined = Base {
            at: &at,
            occupied: &group.places,
            previous: Some((&group.signed, &group.head)),
            ..base
        };
        let state = bo.state(&server).await?;
        bo.device
            .synchronize(&joined, &origin, &state, |_, _| false)?;
        let kim_list = db.device_list(kim.user).await?.unwrap();
        let bo_list = db.device_list(bo.user).await?.unwrap();
        assert_eq!(
            bo.device.review(&joined, true, |p| Review::Authorized(
                if p.account == place.account {
                    &bo_list
                } else {
                    &kim_list
                }
            ))?,
            Gate::Released
        );
        let key = bo.device.make_handoff_key(&room.id())?;
        let request = hermod_proto::due::Due::History {
            address: key.address.clone(),
            device: key.device.clone(),
            epoch: key.epoch,
            key: Box::new(key),
            keep: hermod_proto::Retention::ANY,
        };
        let now = crate::history::now();
        let recipient = db
            .send_permit(&room.id(), bo.user, Some(&bo.session), None)
            .await?
            .unwrap();
        let other = db
            .send_permit(&room.id(), kim.user, Some(&kim.session), None)
            .await?
            .unwrap();
        assert!(
            db.request_history(&room.id(), &request, &other, now)
                .await?
                .is_none()
        );
        assert!(
            db.request_history(&room.id(), &request, &recipient, now + 7 * 86400)
                .await?
                .is_none()
        );
        let id = db
            .request_history(&room.id(), &request, &recipient, now)
            .await?
            .unwrap();
        let address = hermod_proto::account_key(&place.account.address);
        assert!(
            !db.add_bundle_part(&room.id(), id, &address, 1, 0, 2, b"part", now)
                .await?
        );
        Some((id, address))
    } else {
        None
    };
    let send = db
        .send_permit(&room.id(), kim.user, Some(&kim.session), Some(at.epoch))
        .await?
        .unwrap();
    assert_eq!(send.send(|| 1), Some(1));
    assert!(
        db.send_permit(&room.id(), kim.user, None, Some(at.epoch))
            .await?
            .is_none()
    );
    assert!(
        db.send_permit(&room.id(), kim.user, Some(&kim.session), Some(at.epoch + 1))
            .await?
            .is_none()
    );
    assert!(
        db.store_text(&room.id(), None, 100, at.epoch, b"first")
            .await?
            .is_some()
    );
    use crate::hub::{Outbound, SendBudget, out_queue};
    use hermod_proto::{
        RoomEvent, ServerMessage,
        moderation::{PacketLength, VoiceQuality},
    };
    let (tx, mut rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
    {
        let mut rooms = server.rooms.lock();
        let conn = rooms.connect(
            crate::rooms::Sink::Device(tx),
            first[0].account.address.clone(),
            kim.user,
            Some(first[0].device.clone()),
        );
        rooms.open(conn, &room.id(), vec![], None, 10).unwrap();
        assert!(
            rooms
                .talk_start(
                    conn,
                    &room.id(),
                    &send,
                    vec![],
                    None,
                    Some(at.epoch),
                    None,
                    VoiceQuality::Standard,
                    (VoiceQuality::High, PacketLength::default())
                )
                .is_some()
        );
    }
    let receipt = db.departure(place, signed.clone(), bo.user, HOST).await?;
    if let Some((id, address)) = &history {
        assert!(
            !db.add_bundle_part(
                &room.id(),
                *id,
                address,
                1,
                1,
                2,
                b"held",
                crate::history::now()
            )
            .await?
        );
        assert!(db.waiting_bundles(&room.id()).await?.is_empty());
    }
    server
        .rooms
        .lock()
        .expire_talks(std::time::Duration::from_secs(3600));
    let mut stopped = 0;
    while let Some(Outbound::Text(text)) = rx.try_next() {
        if let Ok(ServerMessage::Room {
            event:
                RoomEvent::TalkEnded {
                    reason: Some(reason),
                    ..
                },
        }) = ServerMessage::from_json(&text)
        {
            assert!(reason.contains("paused"));
            stopped += 1;
        }
    }
    assert_eq!(stopped, 1);
    assert!(send.send(|| 1).is_none());
    let frames = vec![b"late".to_vec()];
    assert!(
        db.store_turn(crate::db::NewTurn {
            room: &room.id(),
            owner: None,
            at: 101,
            note: b"held",
            frames: &frames,
            epoch: at.epoch,
            millis: 10
        })
        .await?
        .is_none()
    );
    assert!(
        db.send_permit(&room.id(), kim.user, Some(&kim.session), Some(at.epoch))
            .await?
            .is_none()
    );
    assert!(!db.add_welcome(&room.id(), at.epoch, b"hold", true).await?);
    assert!(
        !db.put_seen(&room.id(), kim.user, 101, at.epoch, b"receipt")
            .await?
    );
    assert!(
        db.store_text(&room.id(), None, 101, at.epoch, b"blocked")
            .await?
            .is_none()
    );
    assert!(matches!(&receipt,Some(Event::Received{request}) if *request==signed.digest()));
    let pending = kim.state(&server).await?;
    let batch = pending.open(&origin.key.key).unwrap();
    assert_eq!(batch.position.epoch, at.epoch);
    assert_eq!(batch.position.revision, at.revision + 1);
    assert!(batch.held);
    assert_eq!(batch.proposals.len(), 1);
    assert_eq!(batch.proposals[0].target.place, *place);
    assert!(batch.available[0].source.covers_departure(place));
    if rotation.is_none() {
        nominations::exercise(&server, &room, &mut kim, &bo, &first[0], &batch).await?;
        assert_eq!(kim.state(&server).await?, pending);
    }
    drop(server);
    db.close().await;
    let db = Db::open(&path).await?;
    let server = AppState::open(config, db.clone(), false).await?;
    assert!(db.departure(place, signed.clone(), bo.user, HOST).await? == receipt);
    assert_eq!(kim.state(&server).await?, pending);
    let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    assert_eq!(live.places.len(), 2);
    assert!(
        removals::authorized(&mut *db.pool.acquire().await?, &live, place)
            .await?
            .is_none()
    );
    let base = Base {
        at: &live.at,
        occupied: &live.places,
        previous: Some((&live.signed, &live.head)),
        ..base
    };
    kim.device
        .synchronize(&base, &origin, &pending, |_, _| false)?;
    bo.device
        .synchronize(&base, &origin, &pending, |_, _| false)?;
    if let Some(revoke) = rotation {
        use hermod_proto::keylog::Discovery;
        assert!(db.request_proposer_rotation(key.generation, revoke).await?);
        let q = Discovery::begin(HOST, None, None, crate::history::now())
            .unwrap()
            .inspect(key.generation)
            .unwrap();
        let answer = server.key_log.proposer(q.request().clone()).await?.unwrap();
        let checked = q.verify(&answer, &origin, crate::history::now()).unwrap();
        let next = checked.active().unwrap();
        let state = kim.state(&server).await?;
        let changed = state.open(&origin.key.key).unwrap();
        assert!(changed.held);
        assert_eq!(changed.position.epoch, base.at.epoch);
        assert!(changed.position.revision > base.at.revision);
        let base = Base {
            at: &changed.position,
            ..base
        };
        kim.device
            .synchronize(&base, &origin, &state, |_, c| c.revoked_by(&key, &checked))?;
        if revoke {
            assert_eq!(changed.canceled.len(), 1);
            assert!(changed.proposals.is_empty());
            assert!(
                kim.device
                    .carry_batch(&room, &base, &first[0], true, |_, _| true)
                    .is_err()
            );
            let change = kim.device.rotate(&room, &base, &first[0], next)?;
            let at = kim.commit(&db, &room, next, &change).await?;
            assert_eq!(at.epoch, 3);
            let revised = kim.state(&server).await?;
            let queue = revised.open(&origin.key.key).unwrap();
            assert_eq!(queue.generation, next.generation);
            assert_eq!(queue.available, batch.available);
            assert_eq!(queue.proposals.len(), 1);
            assert_ne!(
                queue.proposals[0].target.reference,
                batch.proposals[0].target.reference
            );
            let h = change.head().open(&first[0].device_key).unwrap();
            let base = Base {
                at: &queue.position,
                installed: Some(next),
                previous: Some((change.head(), &h)),
                ..base
            };
            kim.device
                .synchronize(&base, &origin, &revised, |_, _| false)?;
            let remove = kim
                .device
                .carry_batch(&room, &base, &first[0], true, |a, e| {
                    e.source.covers_departure(a)
                })?;
            kim.commit(&db, &room, next, &remove).await?;
        } else {
            assert_eq!(changed.proposals, batch.proposals);
            assert!(changed.canceled.is_empty());
            assert!(kim.device.rotate(&room, &base, &first[0], next).is_err());
            let remove = kim
                .device
                .carry_batch(&room, &base, &first[0], true, |a, e| {
                    e.source.covers_departure(a)
                })?;
            let at = kim.commit(&db, &room, next, &remove).await?;
            assert_eq!(at.epoch, 3);
            let waiting = kim.state(&server).await?;
            let held = waiting.open(&origin.key.key).unwrap();
            assert!(held.held && held.proposals.is_empty());
            let h = remove.head().open(&first[0].device_key).unwrap();
            let base = Base {
                at: &held.position,
                occupied: &first,
                previous: Some((remove.head(), &h)),
                ..base
            };
            kim.device
                .synchronize(&base, &origin, &waiting, |_, _| false)?;
            let change = kim.device.rotate(&room, &base, &first[0], next)?;
            kim.commit(&db, &room, next, &change).await?;
        }
        let after = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
            .await?
            .unwrap();
        assert_eq!(after.key, *next);
        assert_eq!(after.at.epoch, 4);
        assert_eq!(after.places, first);
        let mut conn = db.pool.acquire().await?;
        assert!(hermod_proposer::Proposer::load(&Storage::new(&mut conn), &key.key).is_err());
        let wrong = Current {
            at: &after.at,
            occupied: &after.places,
            installed: Some(&key),
        };
        assert!(after.observer.target(&wrong, &first[0]).is_err());
        drop(conn);
        assert!(
            !kim.state(&server)
                .await?
                .open(&origin.key.key)
                .unwrap()
                .held
        );
        return Ok(None);
    }
    assert!(
        bo.device
            .carry_batch(&room, &base, place, true, |_, _| true)
            .is_err()
    );
    let removal = kim
        .device
        .carry_batch(&room, &base, &first[0], true, |a, e| {
            e.source.covers_departure(a)
        })?;
    let at = kim.commit(&db, &room, &key, &removal).await?;
    assert_eq!(at.epoch, 3);
    let after = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    assert_eq!(after.places, first);
    if let Some((_, address)) = history {
        assert!(
            db.handoff(&room.id(), &address, &place.device)
                .await?
                .is_none()
        );
        assert!(db.dues(&room.id()).await?.is_empty());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM history_bundles")
                .fetch_one(&db.pool)
                .await?,
            0
        );
    }
    assert!(
        db.send_permit(&room.id(), kim.user, Some(&kim.session), Some(at.epoch))
            .await?
            .is_some()
    );
    assert!(send.send(|| 1).is_none());
    assert!(
        db.store_text(&room.id(), None, 102, at.epoch - 1, b"late")
            .await?
            .is_none()
    );
    assert!(
        db.store_text(&room.id(), None, 103, at.epoch, b"next")
            .await?
            .is_some()
    );
    assert!(
        !kim.state(&server)
            .await?
            .open(&origin.key.key)
            .unwrap()
            .held
    );
    assert!(db.departure(place, signed, bo.user, HOST).await?.is_none());
    let data = sqlx::query_scalar::<_, Vec<u8>>("SELECT evidence FROM group_replay WHERE epoch=3")
        .fetch_one(&db.pool)
        .await?;
    let saved: replay::Saved = serde_json::from_slice(&data)?;
    assert_eq!(saved.evidence.proposals, batch.proposals);
    let replay = delivery(&removal, &saved.evidence.proposals);
    assert_eq!(
        bo.device.receive_change(&room, &base, &replay, |a, e| {
            assert_eq!(a, place);
            assert!(e.source.covers_departure(a));
            Judgment::Supported
        })?,
        Applied::Removed
    );
    Ok(rotation.is_none().then(|| Departed {
        server,
        room: room.id(),
        kim: kim.user,
        bo: bo.user,
        _dir: dir,
    }))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_change_covers_offline_places_and_withdraws_only_its_own_cause()
-> anyhow::Result<()> {
    use hermod_proto::proposed::Superseding;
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
    let room = RoomKey::random();
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let mut kim = Member::new(&db, &group, "kim").await?;
    let observer = Member::new(&db, &group, "bo").await?;
    let channel = Channel {
        host: HOST.into(),
        creation: Id::fresh(),
        origin_hash: first_link(&group.room),
    };
    let at = Position {
        group,
        epoch: 0,
        revision: 1,
        control_revision: 0,
    };
    let first = [kim.slot.admission(0, Some(0))?];
    let place = &first[0];
    let base = Base {
        channel: &channel,
        at: &at,
        occupied: &first,
        installed: Some(&key),
        previous: None,
    };
    let start = kim.device.start_group(&room, &base, &kim.slot)?;
    let at = kim.commit(&db, &room, &key, &start).await?;
    contacts::confirm(&server, &kim, &observer, &channel, &at).await?;
    let state = kim.state(&server).await?;
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    assert!(!state.open(&origin.key.key).unwrap().held);
    let head = start.head().open(&place.device_key).unwrap();
    let base = Base {
        at: &at,
        previous: Some((start.head(), &head)),
        ..base
    };
    kim.device
        .synchronize(&base, &origin, &state, |_, _| false)?;
    let sign = |version, key| {
        kim.secret.sign_device_list(
            &place.account.address,
            version,
            vec![DeviceEntry {
                device: place.device.clone(),
                key,
            }],
        )
    };
    let changed = sign(2, observer.device.device_key());
    let restored = sign(3, place.device_key.to_vec());
    let again = sign(4, observer.device.device_key());
    let latest = sign(5, place.device_key.to_vec());
    // A late failure writing the transparency log must leave the room
    // and the previously verified list untouched.
    sqlx::query("CREATE TRIGGER fail_list BEFORE INSERT ON key_log BEGIN SELECT RAISE(ABORT,'test list failure'); END")
        .execute(&db.pool).await?;
    let error = db
        .set_device_list(kim.user, 2, &changed, 100, &[vec![7]])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("test list failure"));
    sqlx::query("DROP TRIGGER fail_list")
        .execute(&db.pool)
        .await?;
    assert_eq!(kim.state(&server).await?, state);
    assert!(db.set_device_list(kim.user, 2, &changed, 0, &[]).await?);
    assert!(server.group_state(kim.user, &kim.session).await?.is_none());
    let pending = observer.state(&server).await?;
    let held = pending.open(&origin.key.key).unwrap();
    assert!(held.held);
    assert_eq!(held.proposals.len(), 1);
    assert_eq!(held.proposals[0].target.place, *place);
    assert!(held.available[0].source.covers_delisting(place, &changed));
    assert_eq!(held.position.revision, at.revision + 1);
    let base = Base {
        at: &held.position,
        ..base
    };
    kim.device
        .synchronize(&base, &origin, &pending, |_, _| false)?;
    assert!(db.set_device_list(kim.user, 3, &restored, 0, &[]).await?);
    assert!(!db.set_device_list(kim.user, 2, &changed, 0, &[]).await?);
    let released = observer.state(&server).await?;
    let clear = released.open(&origin.key.key).unwrap();
    assert!(!clear.held);
    assert!(clear.proposals.is_empty());
    assert_eq!(clear.canceled.len(), 1);
    let base = Base {
        at: &clear.position,
        ..base
    };
    kim.device.synchronize(
        &base,
        &origin,
        &released,
        |_, c| matches!(&c.superseding,Superseding::Devices{list} if list==&restored),
    )?;
    let left = kim.device.depart(place).unwrap();
    assert!(db.departure(place, left, kim.user, HOST).await?.is_some());
    let leave = observer
        .state(&server)
        .await?
        .open(&origin.key.key)
        .unwrap();
    assert_eq!(leave.proposals.len(), 1);
    assert!(db.set_device_list(kim.user, 4, &again, 0, &[]).await?);
    let both = observer
        .state(&server)
        .await?
        .open(&origin.key.key)
        .unwrap();
    assert_eq!(both.proposals.len(), 1);
    assert_eq!(both.proposals[0].proposal, leave.proposals[0].proposal);
    assert_eq!(both.proposals[0].target.overlaps.len(), 1);
    assert!(db.set_device_list(kim.user, 5, &latest, 0, &[]).await?);
    let still = observer
        .state(&server)
        .await?
        .open(&origin.key.key)
        .unwrap();
    assert!(still.held);
    assert_eq!(still.proposals, leave.proposals);
    assert_eq!(still.available, leave.available);
    assert_eq!(still.canceled.len(), 2);
    Ok(())
}
