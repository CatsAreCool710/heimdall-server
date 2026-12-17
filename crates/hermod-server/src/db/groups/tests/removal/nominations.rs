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

async fn connect(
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
            event: RoomEvent::Group { answer },
        }) = ServerMessage::from_json(&json)
            && let Event::Nominated { nomination } = *answer
        {
            out.push(nomination);
        }
    }
    out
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
