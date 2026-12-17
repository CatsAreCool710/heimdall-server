use super::*;
use hermod_proto::{objects::Manifest, restart::RestartState};

async fn replace(server: &AppState, old: &Member, group: &Group) -> anyhow::Result<Member> {
    let db = &server.db;
    let mut phone = another_phone(db, old, group).await?;
    let account = phone.session.binding().challenge.account.clone();
    let list = phone.secret.sign_device_list(
        &account.address,
        3,
        vec![DeviceEntry {
            device: phone.device.id().into(),
            key: phone.device.device_key(),
        }],
    );
    assert!(db.set_device_list(phone.user, 3, &list, 0, &[]).await?);
    let at = crate::history::now();
    let pending = Pending::issue(
        HOST.into(),
        HOST.into(),
        account,
        group.room.clone(),
        Id::fresh(),
        at,
    )
    .unwrap();
    phone.proof = phone
        .slot
        .proof(&phone.device, HOST, pending.challenge(), &list)?;
    phone.session = pending.accept(phone.proof.clone(), &list, at).unwrap();
    Ok(phone)
}

async fn read(server: &AppState, member: &Member, m: &Manifest) -> anyhow::Result<Vec<u8>> {
    let mut bytes = vec![];
    for index in 0..m.count {
        let ask = Request::Fetch {
            manifest: m.clone(),
            index,
        };
        let Some(Event::Part { part }) = server
            .restart_state(member.user, &member.session, &ask)
            .await?
        else {
            panic!("missing restart page")
        };
        assert_eq!(part.manifest, *m);
        assert_eq!(part.index, index);
        bytes.extend(part.bytes);
    }
    assert!(m.matches(&bytes));
    Ok(bytes)
}

async fn freeze(
    server: &AppState,
    member: &Member,
) -> anyhow::Result<(
    Signed<RestartState>,
    RestartState,
    Signed<hermod_proto::restart::Place>,
)> {
    let keys = crate::federation::keys::published(&server.db, crate::history::now()).await?;
    let key = &keys[0].key;
    let state = member.state(server).await?.open(key).unwrap();
    assert!(state.held);
    let ask = Request::RestartState {
        position: state.position.clone(),
    };
    let Some(Event::RestartState {
        state: signed,
        place,
    }) = server
        .restart_state(member.user, &member.session, &ask)
        .await?
    else {
        panic!("no restart state")
    };
    let snapshot = signed.open(key).unwrap();
    assert_eq!(snapshot.position, state.position);
    assert_eq!(
        place.open(key).unwrap().account,
        member.session.binding().challenge.account
    );
    Ok((signed, snapshot, place))
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_eligible_replacement_gets_the_complete_frozen_snapshot() -> anyhow::Result<()> {
    for private in [true, false] {
        let Started {
            server,
            room,
            kim,
            bo,
            at,
            start,
            ..
        } = channel_room("bo", true, private).await?;
        let ask = Request::RestartState {
            position: at.clone(),
        };
        assert!(
            server
                .restart_state(kim.user, &kim.session, &ask)
                .await?
                .is_none()
        );
        let phone = replace(&server, &kim, &at.group).await?;
        let (signed, state, _) = freeze(&server, &phone).await?;
        assert_eq!(state.authority.private, private);
        assert_eq!(state.head, *start.head());
        assert_eq!(freeze(&server, &phone).await?.0, signed);
        let ask = Request::RestartState {
            position: state.position.clone(),
        };
        for blocked in [&kim, &bo] {
            assert!(
                server
                    .restart_state(blocked.user, &blocked.session, &ask)
                    .await?
                    .is_none()
            );
        }
        let info = read(&server, &phone, &state.sealed_info).await?;
        assert_eq!(info, start.object(Object::SealedInfo).unwrap());
        assert_ne!(info, start.object(Object::InitialInfo).unwrap());
        let tree = read(&server, &phone, &state.tree).await?;
        assert!(!tree.is_empty());
        assert_eq!(state.evidence.len(), 1);
        let bytes = read(&server, &phone, &state.evidence[0]).await?;
        let page: hermod_proto::restart::RestartPage = serde_json::from_slice(&bytes)?;
        assert_eq!(page.proposals[0].target.place, *start.actor());
        assert_eq!(page.causes.len(), 1);
        assert!(
            server
                .db
                .send_permit(&room.id(), phone.user, Some(&phone.session), Some(at.epoch))
                .await?
                .is_none()
        );
    }
    Ok(())
}
