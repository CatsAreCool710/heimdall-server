//! Check both orders of room access and device proof. The application
//! signer is independently exercised with old OpenMLS groups in protocol.
use super::*;
use crate::{
    AppState, Config,
    history::now,
    hub::{SendBudget, out_queue},
    rooms::{self, Sink, binding::control},
};
use ed25519_dalek::{Signer, SigningKey};
use hermod_e2ee::{AccountSecret, RoomKey};
use hermod_proto::{
    RoomRequest,
    binding::{Binding, Membership, Opening},
    keys::DeviceEntry,
    wire::{Event, Request},
};

const HOST: &str = "example.org";
const ADDRESS: &str = "kim@example.org";
const DEVICE: &str = "kim-device";
const LOGIN: &[u8] = &[3; 32];

#[tokio::test(flavor = "multi_thread")]
async fn only_an_existing_member_open_stops_the_cutover_timer() -> anyhow::Result<()> {
    let config = Config {
        domain: HOST.into(),
        ..Default::default()
    };
    let state = AppState::open(
        std::sync::Arc::new(config),
        Db::open_in_memory().await?,
        false,
    )
    .await?;
    let db = &state.db;
    let user = db.create_user("Kim", "a password").await?.id;
    let secret = AccountSecret::generate();
    db.set_identity(user, &secret.identity_info()).await?;
    let account = db.local_principal(ADDRESS, HOST).await?.unwrap();
    let device = SigningKey::from_bytes(&[5; 32]);
    let member = SigningKey::from_bytes(&[7; 32]);
    let device_key = device.verifying_key().to_bytes().to_vec();
    assert!(db.register_device(DEVICE, user, None, false).await?);
    let list = secret.sign_device_list(
        ADDRESS,
        1,
        vec![DeviceEntry {
            device: DEVICE.into(),
            key: device_key.clone(),
        }],
    );
    assert!(db.set_device_list(user, 1, &list, 0, &[]).await?);
    let (tx, _rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
    let conn =
        state
            .rooms
            .lock()
            .connect(Sink::Device(tx), ADDRESS.into(), user, Some(DEVICE.into()));
    let ask = |a| control(&state, conn, user, None, a);
    let cutover = now() - 10;
    let mut rooms_opened = Vec::new();
    for case in [
        "new account",
        "fresh enrollment",
        "different freeze",
        "invalid room key",
        "stale before",
        "current after",
        "deadline before",
    ] {
        if case == "fresh enrollment" {
            sqlx::query("INSERT INTO adoption_lifetimes(lifetime) VALUES(?)")
                .bind(account.incarnation.0.as_slice())
                .execute(&db.pool)
                .await?;
        }
        let key = RoomKey::random();
        let room = key.id();
        let cutover = if case == "deadline before" {
            now() - hermod_proto::wire::ADOPTION_SECONDS
        } else {
            cutover
        };
        sqlx::query("INSERT INTO rooms(id,auth_key,epoch,group_info,tree,closable) VALUES(?,?,7,X'01',X'02',1)")
            .bind(&room).bind(key.auth_key()).execute(&db.pool).await?;
        sqlx::query("INSERT INTO room_generations(room,generation,revision,phase,cutover,epoch) VALUES(?,1,1,'awaiting',?,7)")
            .bind(&room).bind(cutover).execute(&db.pool).await?;
        let open = || RoomRequest::Open {
            room: room.clone(),
            hub: None,
            at: None,
            auth_key: key.auth_key(),
            proof: key.prove(if case == "invalid room key" {
                &[8; 32]
            } else {
                LOGIN
            }),
            watch: None,
            accept: None,
            keep: None,
        };
        let handle = || rooms::handle(&state, conn, user, false, LOGIN, open());
        let before = matches!(
            case,
            "stale before" | "invalid room key" | "deadline before"
        );
        if !before {
            Box::pin(handle()).await;
            assert!(state.rooms.lock().is_open(conn, &room));
        }
        let Some(Event::Challenge { challenge }) =
            ask(Request::Challenge { room: room.clone() }).await?
        else {
            panic!()
        };
        let membership_key = member.verifying_key().to_bytes();
        let b = Binding {
            challenge,
            membership: Membership {
                identity_key: secret.identity_key(),
                cert: secret.certify(ADDRESS, DEVICE, &device_key),
                signature: device
                    .sign(&Membership::signed_message(&room, &membership_key))
                    .to_bytes()
                    .to_vec(),
            },
            membership_key,
            list_hash: hermod_proto::keylog::device_list_hash(&list),
            list_version: 1,
            opening: (case != "fresh enrollment").then_some(Opening {
                group: hermod_e2ee::Device::open(None)
                    .await?
                    .fresh_group(&key, 1)?,
                epoch: if case == "stale before" { 3 } else { 7 },
                leaf: 0,
                cutover: cutover + i64::from(case == "different freeze"),
                frozen_epoch: 7,
            }),
        };
        let query = hermod_proto::binding::CutoverMember {
            room: room.clone(),
            membership: b.membership.clone(),
            membership_key: b.membership_key,
        };
        let session = b.challenge.session;
        let proof = b
            .prove(&device, member.sign(&b.possession()).to_bytes())
            .unwrap();
        assert!(matches!(
            ask(Request::Bind {
                proof: Box::new(proof)
            })
            .await?,
            Some(Event::Bound { .. })
        ));
        let opened = async || -> anyhow::Result<bool> {
            Ok(awaiting(&mut *db.pool.acquire().await?, &room)
                .await?
                .unwrap()
                .opened
                .is_some())
        };
        if before {
            assert!(!opened().await?);
            Box::pin(handle()).await;
            assert_eq!(
                state.rooms.lock().is_open(conn, &room),
                case != "invalid room key"
            );
        }
        let keep = matches!(case, "stale before" | "current after");
        if case == "deadline before" {
            assert!(db.room_epoch(&room).await?.is_none());
            assert!(
                awaiting(&mut *db.pool.acquire().await?, &room)
                    .await?
                    .is_none()
            );
            continue;
        }
        assert_eq!(opened().await?, keep, "{case}");
        let answer = control(
            &state,
            conn,
            user,
            Some(session),
            Request::CutoverMember {
                member: Box::new(query.clone()),
            },
        )
        .await?;
        if case == "current after" {
            assert!(
                matches!(answer, Some(Event::CutoverAccount{request,account:found}) if request==query.reference() && found==account)
            );
        } else {
            assert!(answer.is_none(), "{case}");
        }
        rooms_opened.push((room, keep));
    }
    db.retire_unopened(cutover + hermod_proto::wire::ADOPTION_SECONDS)
        .await?;
    for (room, keep) in rooms_opened {
        assert_eq!(db.room_epoch(&room).await?.is_some(), keep);
    }
    Ok(())
}
