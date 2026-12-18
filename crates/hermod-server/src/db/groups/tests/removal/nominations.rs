use super::*;
use crate::{
    hub::{OutRx, Outbound, SendBudget, out_queue},
    rooms::{RoomConnId, Sink, binding::control, nomination::pending},
};
use hermod_proto::{
    RoomEvent, ServerMessage,
    proposed::{Nominated, Reason},
    wire::Request,
};

pub(super) async fn connect(
    server: &AppState,
    member: &Member,
    room: &RoomKey,
) -> anyhow::Result<(RoomConnId, Proof, OutRx)> {
    let (tx, rx) = out_queue(1 << 20, &SendBudget::new(1 << 24));
    let conn = {
        let mut rooms = server.rooms.lock();
        let id = rooms.connect(
            Sink::Device(tx),
            member.proof.binding.challenge.account.address.clone(),
            member.user,
            Some(member.device.id().into()),
        );
        rooms
            .open(id, &room.id(), room.auth_key().to_vec(), None, 10)
            .unwrap();
        id
    };
    let ask = |a| control(server, conn, member.user, None, a);
    let Some(Event::Challenge { challenge }) = ask(Request::Challenge { room: room.id() }).await?
    else {
        panic!("missing challenge")
    };
    let list = server.db.device_list(member.user).await?.unwrap();
    let proof = member.slot.proof(&member.device, HOST, &challenge, &list)?;
    assert!(matches!(
        ask(Request::Bind {
            proof: Box::new(proof.clone())
        })
        .await?,
        Some(Event::Bound { .. })
    ));
    Ok((conn, proof, rx))
}

fn nominations(rx: &mut OutRx) -> Vec<Nominated> {
    let mut out = Vec::new();
    while let Some(Outbound::Text(json)) = rx.try_next() {
        if let Ok(ServerMessage::Room {
            event: RoomEvent::Group { hub: None, answer },
        }) = ServerMessage::from_json(&json)
            && let Event::Nominated { nomination } = *answer
        {
            out.push(nomination);
        }
    }
    out
}

pub(super) fn events(rx: &mut OutRx) -> Vec<RoomEvent> {
    let mut out = Vec::new();
    while let Some(Outbound::Text(json)) = rx.try_next() {
        if let Ok(ServerMessage::Room { event }) = ServerMessage::from_json(&json) {
            out.push(event);
        }
    }
    out
}

pub(super) async fn renewal(server: &AppState, room: &RoomKey, kim: &Member) -> anyhow::Result<()> {
    use crate::rooms::nomination::publish;
    use hermod_proto::{
        AdminRequest, ChannelAction, ServerRole,
        moderation::{PacketLength, VoiceQuality},
    };
    let (conn, first, mut inbox) = connect(server, kim, room).await?;
    let name = room.id();
    let ask = |session, action| control(server, conn, kim.user, session, action);
    let state = || Request::State { room: name.clone() };
    let old = first.binding.challenge.session;
    assert!(matches!(
        ask(Some(old), state()).await?,
        Some(Event::State { .. })
    ));
    pending(server).await;
    events(&mut inbox);
    let at = first.binding.challenge.expires;
    publish(server, &name, at, false).await?;
    assert!(events(&mut inbox).is_empty());
    assert!(ask(Some(old), state()).await?.is_none());

    let db = &server.db;
    db.create_user("Pat", "a password").await?;
    assert!(db.set_role("Pat", Some(ServerRole::Admin)).await?);
    let pat = db.find_user("Pat").await?.unwrap();
    let channel = db.server_channels(|_| 0).await?.pop().unwrap();
    let lock = AdminRequest::PublicChannelAction {
        reference: channel.reference,
        revision: channel.revision,
        operation: uuid::Uuid::now_v7().to_string(),
        change: ChannelAction::LockJoins { locked: true },
    };
    assert!(db.control_channel(server, &pat, &lock).await?.is_ok());
    for _ in 0..2 {
        publish(server, &name, at, false).await?;
    }
    let wake = events(&mut inbox);
    let [RoomEvent::Group { hub: None, answer }] = wake.as_slice() else {
        panic!("expected one private challenge")
    };
    let Event::Challenge { challenge } = answer.as_ref() else {
        panic!("sent state before reauthentication")
    };
    assert_ne!(old, challenge.session);
    let list = db.device_list(kim.user).await?.unwrap();
    let bind = |ch| -> anyhow::Result<Request> {
        Ok(Request::Bind {
            proof: Box::new(kim.slot.proof(&kim.device, HOST, ch, &list)?),
        })
    };
    let Some(Event::Bound { session, expires }) = ask(None, bind(challenge)?).await? else {
        panic!()
    };
    assert!(ask(Some(old), state()).await?.is_none());
    assert!(matches!(
        ask(Some(session), state()).await?,
        Some(Event::State { .. })
    ));
    let current = server
        .rooms
        .lock()
        .bound_user(conn, &name)
        .unwrap()
        .1
        .unwrap();
    let permit = db
        .send_permit(&name, kim.user, Some(&current), None)
        .await?
        .unwrap();
    assert_eq!(permit.send_at(expires - 1, || 1), Some(1));
    assert_eq!(permit.send_at(expires, || 1), None);
    assert!(
        server
            .rooms
            .lock()
            .talk_start(
                conn,
                &name,
                &permit,
                vec![],
                None,
                None,
                None,
                VoiceQuality::Standard,
                (VoiceQuality::High, PacketLength::default())
            )
            .is_some()
    );
    let initial = events(&mut inbox);
    assert!(
        initial
            .iter()
            .any(|e| matches!(e, RoomEvent::TalkGranted { .. }))
    );

    // A timely renewal preserves the original stream without a new grant.
    let request = || Request::Challenge { room: name.clone() };
    let Some(Event::Challenge { challenge }) = ask(None, request()).await? else {
        panic!()
    };
    assert!(
        server
            .rooms
            .lock()
            .bound_user(conn, &name)
            .unwrap()
            .1
            .is_some()
    );
    let Some(Event::Bound {
        session: next,
        expires,
    }) = ask(None, bind(&challenge)?).await?
    else {
        panic!()
    };
    assert_ne!(next, session);
    assert!(ask(Some(session), state()).await?.is_none());
    assert!(matches!(
        ask(Some(next), state()).await?,
        Some(Event::State { .. })
    ));
    server.rooms.lock().stop_paused_at(expires - 1);
    assert!(events(&mut inbox).is_empty());
    let Some(Event::Challenge { challenge }) = ask(None, request()).await? else {
        panic!()
    };
    server.rooms.lock().stop_paused_at(expires);
    assert!(matches!(
        events(&mut inbox).as_slice(),
        [RoomEvent::TalkEnded {
            reason: Some(_),
            ..
        }]
    ));
    assert!(matches!(
        ask(None, bind(&challenge)?).await?,
        Some(Event::Bound { .. })
    ));
    server.rooms.lock().stop_paused_at(expires + 1);
    assert!(events(&mut inbox).is_empty());
    Ok(())
}

pub(super) async fn exercise(
    server: &AppState,
    room: &RoomKey,
    kim: &mut Member,
    bo: &Member,
    place: &Admission,
    batch: &State,
) -> anyhow::Result<()> {
    let (target, target_proof, mut out) = connect(server, bo, room).await?;
    let (id, proof, mut inbox) = connect(server, kim, room).await?;
    let offer = || Request::Volunteer {
        position: batch.position.clone(),
        batch: batch.batch,
    };
    assert!(
        control(
            server,
            id,
            kim.user,
            Some(proof.binding.challenge.session),
            offer()
        )
        .await?
        .is_none()
    );
    for (id, user, binding) in [(target, bo.user, &target_proof), (id, kim.user, &proof)] {
        assert!(matches!(
            control(
                server,
                id,
                user,
                Some(binding.binding.challenge.session),
                Request::State { room: room.id() }
            )
            .await?,
            Some(Event::State { .. })
        ));
    }
    pending(server).await;
    assert!(nominations(&mut out).is_empty());
    let asks = nominations(&mut inbox);
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].session, proof.binding.challenge.session);
    assert!(
        control(
            server,
            target,
            bo.user,
            Some(target_proof.binding.challenge.session),
            offer()
        )
        .await?
        .is_none()
    );
    let signed = kim
        .device
        .refuse_nomination(&proof, place, &asks[0], Reason::MissingProof)
        .unwrap();
    let refusal = || Request::DueRefused {
        refusal: signed.clone(),
    };
    assert!(
        control(
            server,
            target,
            bo.user,
            Some(target_proof.binding.challenge.session),
            refusal()
        )
        .await?
        .is_none()
    );
    assert!(
        matches!(control(server,id,kim.user,Some(proof.binding.challenge.session),refusal()).await?,Some(Event::Received{request}) if request==signed.digest())
    );
    assert!(
        control(
            server,
            id,
            kim.user,
            Some(proof.binding.challenge.session),
            refusal()
        )
        .await?
        .is_none()
    );
    pending(server).await;
    assert!(nominations(&mut inbox).is_empty());
    assert!(matches!(
        control(
            server,
            id,
            kim.user,
            Some(proof.binding.challenge.session),
            offer()
        )
        .await?,
        Some(Event::State { .. })
    ));
    server.rooms.lock().disconnect(id);
    let (new_id, next_proof, mut next) = connect(server, kim, room).await?;
    control(
        server,
        new_id,
        kim.user,
        Some(next_proof.binding.challenge.session),
        Request::State { room: room.id() },
    )
    .await?;
    pending(server).await;
    let again = nominations(&mut next);
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].batch, batch.batch);
    assert_ne!(again[0].session, asks[0].session);
    assert!(
        control(
            server,
            new_id,
            kim.user,
            Some(next_proof.binding.challenge.session),
            refusal()
        )
        .await?
        .is_none()
    );
    Ok(())
}
