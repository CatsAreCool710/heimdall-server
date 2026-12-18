use super::*;
use hermod_proto::{
    ServerMessage,
    contact::{Agreement, ExpectedEnd, Pair},
    control::settlement::ChannelNotice,
    wire::{AccountResult, Request},
};

fn agreement(kim: &Member, bo: &Member, channel: &Channel, at: &Position) -> (Pair, Agreement) {
    let pair = Pair {
        inviter: kim.session.binding().challenge.account.clone(),
        recipient: bo.session.binding().challenge.account.clone(),
        room: at.group.room.clone(),
        channel: channel.clone(),
        generation: at.group.generation,
    };
    let offer = kim.secret.offer_contact(&pair).unwrap();
    let grant = bo.secret.accept_contact(&pair, &offer).unwrap();
    (pair, grant)
}

pub(super) async fn confirm(
    server: &AppState,
    kim: &Member,
    bo: &Member,
    channel: &Channel,
    at: &Position,
) -> anyhow::Result<()> {
    let (pair, grant) = agreement(kim, bo, channel, at);
    let request = Request::ConfirmContact {
        agreement: Box::new(grant.clone()),
    };
    assert!(
        server
            .contact(kim.user, &kim.session, &request)
            .await?
            .is_none()
    );
    let Some(Event::ContactConfirmed { confirmed }) =
        server.contact(bo.user, &bo.session, &request).await?
    else {
        panic!("missing contact receipt")
    };
    let keys = crate::federation::keys::published(&server.db, crate::history::now()).await?;
    assert!(confirmed.verified(&pair, &keys[0].origin(HOST), crate::history::now()));
    assert_eq!(confirmed.agreement, grant);
    Ok(())
}

struct PendingRoom {
    key: RoomKey,
    kim: Member,
    bo: Member,
    at: Position,
    channel: Channel,
}

async fn prepare(
    server: &AppState,
    first: Option<&Member>,
    name: &str,
) -> anyhow::Result<PendingRoom> {
    let db = &server.db;
    let key = server.key_log.current_proposer().await?;
    let room = RoomKey::random();
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let mut kim = if let Some(first) = first {
        channels::another_phone(db, first, &group).await?
    } else {
        Member::new(db, &group, "kim").await?
    };
    let bo = Member::new(db, &group, name).await?;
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
    let at = kim.commit(db, &room, &key, &start).await?;
    assert!(
        db.send_permit(&room.id(), kim.user, Some(&kim.session), None)
            .await?
            .is_none()
    );
    assert!(server.group_state(bo.user, &bo.session).await?.is_none());
    assert!(
        !db.can_open_contact(&room.id(), bo.user, Some(&bo.session))
            .await?
    );
    Ok(PendingRoom {
        key: room,
        kim,
        bo,
        channel,
        at,
    })
}

fn config() -> Arc<Config> {
    Arc::new(Config {
        domain: HOST.into(),
        ..Default::default()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offline_contact_ends_before_its_first_join_and_only_once() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pair.db");
    let db = Db::open(&path).await?;
    let server = AppState::open(config(), db.clone(), false).await?;
    let PendingRoom {
        kim,
        bo,
        channel,
        at,
        ..
    } = prepare(&server, None, "sam").await?;
    let name = &at.group.room;
    let (pair, grant) = agreement(&kim, &bo, &channel, &at);
    let invitation = grant.invitation.clone();
    let ask = Request::ConfirmContact {
        agreement: Box::new(grant),
    };
    let status = Request::ContactStatus {
        invitation: invitation.digest(),
    };
    let third = Member::new(&db, &at.group, "ana").await?;
    assert!(
        server
            .contact(third.user, &third.session, &ask)
            .await?
            .is_none()
    );
    assert!(
        server
            .contact(kim.user, &kim.session, &status)
            .await?
            .is_none()
    );
    assert!(server.contact(bo.user, &bo.session, &ask).await?.is_some());
    assert!(
        server
            .contact(third.user, &third.session, &status)
            .await?
            .is_none()
    );
    assert!(
        server
            .group_state(third.user, &third.session)
            .await?
            .is_none()
    );
    assert!(
        !db.close_conversation(name, third.user, Some(&third.session))
            .await?
    );
    let reply = server.contact(kim.user, &kim.session, &status).await?;
    assert!(matches!(reply, Some(Event::ContactConfirmed { .. })));
    assert!(db.server_channels(|_| 0).await?.is_empty());
    assert!(
        db.can_open_contact(name, bo.user, Some(&bo.session))
            .await?
    );
    assert!(
        !db.can_open_contact(name, third.user, Some(&third.session))
            .await?
    );
    assert!(!db.can_open_contact(name, bo.user, None).await?);
    assert!(
        db.contact_identity(&pair.recipient.address, HOST).await?
            == Some(Event::ContactIdentity {
                account: pair.recipient.clone()
            })
    );
    drop(server);
    db.close().await;
    let db = Db::open(&path).await?;
    let server = AppState::open(config(), db.clone(), false).await?;
    assert!(server.contact(bo.user, &bo.session, &ask).await? == reply);
    let permit = db
        .send_permit(name, kim.user, Some(&kim.session), None)
        .await?
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM group_admissions WHERE lifetime=?")
            .bind(pair.recipient.incarnation.0.as_slice())
            .fetch_one(&db.pool)
            .await?,
        0
    );
    assert!(db.delete_user("sam").await.is_err());
    assert!(db.find_user("sam").await?.is_some());
    db.begin_settlement(bo.user, HOST).await?;
    sqlx::query("CREATE TRIGGER fail_contact BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT,'interrupt contact'); END")
        .execute(&db.pool).await?;
    let error = db.erase_settled(bo.user, &config()).await.unwrap_err();
    assert!(format!("{error:#}").contains("interrupt contact"));
    assert!(permit.send(|| ()).is_none());
    assert!(db.room_epoch(name).await?.is_some());
    assert!(db.next_notice(kim.user, None).await?.is_none());
    sqlx::query("DROP TRIGGER fail_contact")
        .execute(&db.pool)
        .await?;
    let other = prepare(&server, Some(&kim), "bo").await?;
    assert!(
        server
            .contact(other.bo.user, &other.bo.session, &ask)
            .await?
            .is_none()
    );
    confirm(&server, &other.kim, &other.bo, &other.channel, &other.at).await?;
    db.erase_settled(bo.user, &config()).await?;
    assert!(
        db.contact_identity(&pair.recipient.address, HOST)
            .await?
            .is_none()
    );
    assert!(db.room_epoch(name).await?.is_none());
    assert!(db.room_epoch(&other.at.group.room).await?.is_some());
    assert!(
        db.send_permit(
            &other.at.group.room,
            other.kim.user,
            Some(&other.kim.session),
            None
        )
        .await?
        .is_some()
    );
    for table in [
        "contact_rooms",
        "public_heads",
        "group_admissions",
        "group_replay",
        "history_handoffs",
        "room_items",
    ] {
        let sql = format!("SELECT count(*) FROM {table} WHERE room=?");
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&sql)
                .bind(name)
                .fetch_one(&db.pool)
                .await?,
            0
        );
    }
    drop(server);
    db.close().await;
    let db = Db::open(&path).await?;
    let server = AppState::open(config(), db.clone(), false).await?;
    let new = db.create_user("sam", "new password").await?;
    db.set_identity(new.id, &bo.secret.identity_info()).await?;
    assert!(server.contact(new.id, &bo.session, &ask).await?.is_none());
    assert!(db.next_notice(new.id, None).await?.is_none());
    let Some(ServerMessage::AccountControl { answer }) = db.next_notice(kim.user, None).await?
    else {
        panic!("missing ending")
    };
    let AccountResult::Change { notice } = *answer else {
        panic!("wrong notice")
    };
    assert_eq!(notice.channel, channel);
    let ChannelNotice::ContactEnded { proof } = notice.change else {
        panic!("wrong conversation")
    };
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    assert!(proof.verified(
        &ExpectedEnd {
            pair: &pair,
            invitation: &invitation,
            recipient: &pair.inviter,
            hub: &origin,
            home: &origin,
            notice: notice.id
        },
        crate::history::now()
    ));
    assert!(
        db.next_notice(kim.user, Some((notice.id, notice.revision)))
            .await?
            .is_none()
    );
    assert!(db.next_notice(kim.user, None).await?.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_change_ends_only_bound_contacts_and_requires_fresh_consent() -> anyhow::Result<()>
{
    for (confirmed, creator) in [(true, false), (true, true), (false, true), (false, false)] {
        let db = Db::open_in_memory().await?;
        let server = AppState::open(config(), db.clone(), false).await?;
        let PendingRoom {
            kim,
            bo,
            channel,
            at,
            ..
        } = prepare(&server, None, "bo").await?;
        let (pair, grant) = agreement(&kim, &bo, &channel, &at);
        if confirmed {
            confirm(&server, &kim, &bo, &channel, &at).await?;
        }
        let (actor, peer, name) = if creator {
            (&kim, &bo, "kim")
        } else {
            (&bo, &kim, "bo")
        };
        Box::pin(crate::db::identity::tests::replace(
            &server,
            name,
            Some(&actor.secret),
        ))
        .await?;
        let ask = Request::ConfirmContact {
            agreement: Box::new(grant.clone()),
        };
        assert!(server.contact(bo.user, &bo.session, &ask).await?.is_none());
        assert_eq!(
            db.room_epoch(&at.group.room).await?.is_none(),
            creator || confirmed
        );
        let notice = db.next_notice(peer.user, None).await?;
        if confirmed {
            let Some(ServerMessage::AccountControl { answer }) = notice else {
                panic!("no contact ending")
            };
            let AccountResult::Change { notice } = *answer else {
                panic!("wrong notice")
            };
            let ChannelNotice::ContactEnded { proof } = notice.change else {
                panic!("wrong ending")
            };
            let now = crate::history::now();
            let keys = crate::federation::keys::published(&db, now).await?;
            let origin = keys[0].origin(HOST);
            assert!(proof.verified(
                &ExpectedEnd {
                    pair: &pair,
                    invitation: &grant.invitation,
                    recipient: &peer.session.binding().challenge.account,
                    hub: &origin,
                    home: &origin,
                    notice: notice.id,
                },
                now
            ));
        } else {
            assert!(notice.is_none());
        }
        db.operator_closure(actor.user, &server.config).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn closure_before_confirmation_never_promotes_a_pending_contact() -> anyhow::Result<()> {
    for creator in [false, true] {
        let db = Db::open_in_memory().await?;
        let server = AppState::open(config(), db.clone(), false).await?;
        let PendingRoom {
            kim,
            bo,
            channel,
            at,
            ..
        } = prepare(&server, None, "bo").await?;
        let (_, grant) = agreement(&kim, &bo, &channel, &at);
        let ask = Request::ConfirmContact {
            agreement: Box::new(grant),
        };
        let closing = if creator { kim.user } else { bo.user };
        db.begin_settlement(closing, HOST).await?;
        assert!(server.contact(bo.user, &bo.session, &ask).await?.is_none());
        db.erase_settled(closing, &config()).await?;
        assert!(server.contact(bo.user, &bo.session, &ask).await?.is_none());
        assert_eq!(db.room_epoch(&at.group.room).await?.is_none(), creator);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM member_notices")
                .fetch_one(&db.pool)
                .await?,
            0
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn staff_closure_stops_live_contact_routing_without_erasing_peer_history()
-> anyhow::Result<()> {
    use crate::{
        admin::Answer,
        hub::{SendBudget, out_queue},
        rooms::Sink,
    };
    use hermod_proto::{AdminRequest, ServerRole};
    let db = Db::open_in_memory().await?;
    let server = AppState::open(config(), db.clone(), false).await?;
    let PendingRoom {
        key,
        kim,
        bo,
        channel,
        at,
    } = prepare(&server, None, "bo").await?;
    confirm(&server, &kim, &bo, &channel, &at).await?;
    let room = key.id();
    let (tx, mut rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
    let conn = {
        let mut rooms = server.rooms.lock();
        let conn = rooms.connect(
            Sink::Device(tx),
            bo.session.binding().challenge.account.address.clone(),
            bo.user,
            Some(bo.device.id().into()),
        );
        rooms.open(conn, &room, key.auth_key(), None, 10).unwrap();
        assert!(rooms.is_open(conn, &room));
        conn
    };
    db.create_user("Pat", "a password").await?;
    assert!(db.set_role("Pat", Some(ServerRole::Admin)).await?);
    let staff = db.find_user("Pat").await?.unwrap();
    let login = Id::fresh();
    let operation = Id::fresh();
    let request = AdminRequest::ReviewClosure {
        name: "kim".into(),
        operation,
    };
    let Some(Answer::Review(review)) = db.staff_closure(&server, &staff, login, &request).await?
    else {
        panic!("review")
    };
    assert!(!serde_json::to_string(&review)?.contains(&room));
    let ServerMessage::ClosureReview { subject, name, .. } = *review else {
        panic!("wrong review")
    };
    let action = AdminRequest::FinalClosure {
        name,
        operation,
        subject,
        confirmed: true,
    };
    for _ in 0..2 {
        let Some(Answer::Done(msg)) = db.staff_closure(&server, &staff, login, &action).await?
        else {
            panic!("closure")
        };
        assert!(!msg.contains(&room));
    }
    assert!(!server.rooms.lock().is_open(conn, &room));
    assert!(server.rooms.lock().pending_key(conn, &room).is_none());
    assert!(rx.try_next().is_none());
    assert!(db.next_notice(bo.user, None).await?.is_some());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM member_notices")
            .fetch_one(&db.pool)
            .await?,
        1
    );
    Ok(())
}
