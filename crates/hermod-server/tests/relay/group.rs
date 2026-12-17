//! Exercise the same bound transport as a device, with real MLS changes.
use super::*;
use hermod_e2ee::{
    Device,
    membership::Enrollment,
    round::{Base, Draft, Join, Snapshot},
};
use hermod_proto::{
    Reach,
    binding::{Group, Id, Proof},
    federation::ServerKey,
    keylog::Discovery,
    keys::DeviceEntry,
    moderation::{Admin, ChannelState, Level, NextRoster},
    objects::{Assembly, Manifest, Object},
    proposed::{Outcome, Position, Reason, Status},
    wire::{Event, Request},
};
use hermod_server::history::now;

const HOST: &str = "example.org";

struct Peer {
    person: Person,
    origin: ServerKey,
    device: Device,
    slot: Enrollment,
    proof: Proof,
}

async fn exchange(ws: &mut Ws, session: Option<Id>, action: Request) -> Event {
    let reading = matches!(action, Request::State { .. });
    send_room_as_is(
        ws,
        RoomRequest::Group {
            session,
            action: Box::new(action),
        },
    )
    .await;
    loop {
        match recv_room(ws).await {
            RoomEvent::Group { answer } => match *answer {
                // State also arrives unsolicited after confirmation.
                Event::State { .. } if !reading => continue,
                event => return event,
            },
            RoomEvent::Joined { .. } => continue,
            other => panic!("unexpected reply to a group request {other:?}"),
        }
    }
}

impl Peer {
    async fn connect(
        server: &Server,
        name: &str,
        secret: AccountSecret,
        scope: &Group,
        key: &RoomKey,
    ) -> anyhow::Result<Self> {
        let mut device = Device::open(None).await?;
        let address = format!("{}@{HOST}", name.to_lowercase());
        device.bind(&address).await?;
        device.set_secret(secret.clone()).await?;
        let user = server.db.find_user(name).await?.unwrap().id;
        let list = secret.sign_device_list(
            &address,
            1,
            vec![DeviceEntry {
                device: device.id().into(),
                key: device.device_key(),
            }],
        );
        let (mut ws, welcome) = login_as(&server.url, name, device.id()).await;
        let ServerMessage::Welcome { server_keys, .. } = welcome else {
            unreachable!()
        };
        let origin = server_keys.into_iter().find(|k| k.valid_at(now())).unwrap();
        assert!(server.db.set_device_list(user, 1, &list, 0, &[]).await?);
        let login = challenge(&mut ws).await;
        let Event::Challenge { challenge: ch } =
            exchange(&mut ws, None, Request::Challenge { room: key.id() }).await
        else {
            panic!("no room challenge")
        };
        let slot = device.enroll(&ch.account, scope)?;
        let proof = slot.proof(&device, HOST, &ch, &list)?;
        assert!(
            matches!(exchange(&mut ws,None,Request::Bind{proof:Box::new(proof.clone())}).await,Event::Bound{session, expires} if session==ch.session && expires==ch.expires)
        );
        let mut person = Person {
            ws,
            name: name.to_string(),
            challenge: login,
            secret: None,
        };
        person.open(key).await;
        person.secret = Some(secret);
        Ok(Self {
            person,
            origin,
            device,
            slot,
            proof,
        })
    }
    async fn ask(&mut self, action: Request) -> Event {
        let session = action
            .needs_session()
            .then_some(self.proof.binding.challenge.session);
        exchange(&mut self.person.ws, session, action).await
    }
    async fn submit(&mut self, draft: &Draft) -> Event {
        for part in draft.parts() {
            assert!(matches!(
                self.ask(Request::Upload { part }).await,
                Event::Received { .. }
            ));
        }
        let mutation = draft.authorize(&self.device, &self.proof).unwrap();
        self.ask(Request::Submit { mutation }).await
    }
    async fn commit(&mut self, draft: &Draft) -> anyhow::Result<Box<Status>> {
        let Event::Status { status } = self.submit(draft).await else {
            panic!("no commit receipt")
        };
        assert!(status.answers(draft.attempt(), draft.submission()));
        assert_eq!(status.outcome, Outcome::Accepted);
        assert!(self.device.settle(&status)?);
        Ok(status)
    }
    async fn fetch(&mut self, snapshot: Id, m: &Manifest) -> anyhow::Result<Vec<u8>> {
        let mut parts = Assembly::new(m.clone(), snapshot, now())?;
        for index in 0..m.count {
            let Event::Part { part } = self
                .ask(Request::Fetch {
                    manifest: m.clone(),
                    index,
                })
                .await
            else {
                panic!("missing part")
            };
            parts.put(snapshot, part, now())?;
        }
        Ok(parts.finish(now())?)
    }
}

async fn identity(server: &Server, name: &str) -> anyhow::Result<AccountSecret> {
    let secret = AccountSecret::generate();
    let user = server.db.find_user(name).await?.unwrap();
    assert!(
        server
            .db
            .publish_identity(user.id, &secret.identity_info(), None, None, 0, &[])
            .await?
    );
    Ok(secret)
}

async fn den(server: &Server, owner: &AccountSecret) -> anyhow::Result<RoomKey> {
    let key = RoomKey::for_channel("den", HOST, Reach::Local);
    let roster = NextRoster::first(&key.id()).roster(vec![Admin {
        address: "kim@example.org".into(),
        key: owner.identity_key(),
        level: Level::Owner,
    }]);
    let staff = ChannelState::start(&key.id(), owner.sign_roster(&roster)).unwrap();
    assert!(
        server
            .db
            .create_channel("den", HOST, Some(&staff), None, Reach::Local)
            .await?
            .unwrap()
            .is_some()
    );
    Ok(key)
}

#[tokio::test(flavor = "multi_thread")]
async fn room_groups_are_kept_in_order() -> anyhow::Result<()> {
    let server = start().await;
    let owner = identity(&server, "Kim").await?;
    let key = den(&server, &owner).await?;
    let scope = Device::open(None).await?.fresh_group(&key, 1)?;
    let mut kim = Peer::connect(&server, "Kim", owner, &scope, &key).await?;
    let sam = identity(&server, "Sam").await?;
    let mut sam = Peer::connect(&server, "Sam", sam, &scope, &key).await?;
    let ana = identity(&server, "Ana").await?;
    let mut ana = Peer::connect(&server, "Ana", ana, &scope, &key).await?;
    let lookup = Discovery::begin(HOST, None, None, now()).unwrap();
    let Event::Proposer { proof } = kim
        .ask(Request::Proposer {
            lookup: lookup.request().clone(),
        })
        .await
    else {
        panic!("missing logged key")
    };
    let verified = lookup
        .verify(&proof, &kim.origin.origin(HOST), now())
        .unwrap();
    let read = || Request::State { room: key.id() };
    let Event::Preparation {
        channel: Some(channel),
        generation: 1,
        revision,
        control_revision,
        frozen: None,
        ..
    } = kim.ask(read()).await
    else {
        panic!("room not empty")
    };
    let at = Position {
        group: scope,
        epoch: 0,
        revision,
        control_revision,
    };
    let occupied = [kim.slot.admission(0, Some(0))?];
    let base = Base {
        channel: &channel,
        at: &at,
        installed: verified.active(),
        occupied: &occupied,
        previous: None,
    };
    let first = kim.device.start_group(&key, &base, &kim.slot)?;
    let other = [ana.slot.admission(0, Some(0))?];
    let competing = ana.device.start_group(
        &key,
        &Base {
            occupied: &other,
            ..base
        },
        &ana.slot,
    )?;
    let status = kim.commit(&first).await?;
    assert_eq!(status.current.epoch, 1);
    assert!(
        matches!(ana.submit(&competing).await,Event::Refused{request, reason:Reason::Stale} if request == competing.submission())
    );
    let saved = kim
        .ask(Request::Status {
            attempt: first.attempt().clone(),
            submission: first.submission(),
        })
        .await;
    assert!(matches!(saved,Event::Status {status:s} if s==status));

    // Prepare two real changes at the same position.
    let Event::State { state: own } = kim.ask(read()).await else {
        panic!("missing state")
    };
    let previous = first.head().open(&first.actor().device_key).unwrap();
    let base = Base {
        at: &status.current,
        previous: Some((first.head(), &previous)),
        ..base
    };
    kim.device
        .synchronize(&base, &kim.origin.origin(HOST), &own, |_, _| false)?;
    let late = kim.device.renew_group(&key, &base, &occupied[0])?;
    let Event::State { state } = sam.ask(read()).await else {
        panic!("missing join state")
    };
    let Event::Snapshot {
        position,
        snapshot,
        tree,
        sealed_info,
        head,
        signer_leaf,
    } = sam
        .ask(Request::Snapshot {
            position: status.current.clone(),
        })
        .await
    else {
        panic!("missing tree")
    };
    assert_eq!(position, status.current);
    assert_eq!(signer_leaf, 0);
    assert_eq!(head, *first.head());
    let info = sam.fetch(snapshot, &sealed_info).await?;
    assert_eq!(info, first.object(Object::SealedInfo).unwrap());
    let tree = sam.fetch(snapshot, &tree).await?;
    let join = sam.device.join_group(
        &key,
        &base,
        &sam.slot,
        Join {
            snapshot: Snapshot {
                info: &info,
                tree: &tree,
            },
            note: b"",
            origin: &sam.origin.origin(HOST),
            state: &state,
        },
    )?;
    let accepted = sam.commit(&join).await?;
    assert_eq!(accepted.current.epoch, 2);
    let notification = wait_room(&mut kim.person.ws, |event| {
        matches!(event,
        RoomEvent::Group{answer} if matches!(answer.as_ref(), Event::Commit{..}))
    })
    .await;
    let RoomEvent::Group { answer } = notification else {
        unreachable!()
    };
    let Event::Commit {
        record: sent,
        head: announced,
    } = *answer
    else {
        unreachable!()
    };
    assert_eq!(announced, *join.head());
    assert_eq!(sent.sequence, 2);
    let Event::Status { status: stale } = kim.submit(&late).await else {
        panic!("missing stale receipt")
    };
    assert!(stale.answers(late.attempt(), late.submission()));
    assert_eq!(stale.winner, Some(join.attempt().attempt));
    assert_eq!(
        stale.outcome,
        Outcome::Rejected {
            reason: Reason::Stale
        }
    );
    assert!(kim.device.settle(&stale)?);

    // Replay from the last accepted epoch returns the exact live record.
    let position = accepted.current;
    let Event::Snapshot {
        snapshot,
        sealed_info,
        ..
    } = kim
        .ask(Request::Snapshot {
            position: position.clone(),
        })
        .await
    else {
        panic!("missing updated tree")
    };
    let Event::Commit { record, head } = kim
        .ask(Request::Replay {
            position,
            snapshot,
            after: 1,
        })
        .await
    else {
        panic!("missing replay")
    };
    assert_eq!(head, announced);
    assert_eq!(record, sent);
    assert!(record.fetch(Object::InitialInfo).is_none());
    let wire = kim
        .fetch(snapshot, &record.fetch(Object::Commit).unwrap())
        .await?;
    assert_eq!(wire, join.object(Object::Commit).unwrap());
    let note = kim
        .fetch(snapshot, &record.fetch(Object::SealedJoin).unwrap())
        .await?;
    assert_eq!(note, join.object(Object::SealedJoin).unwrap());
    let evidence: hermod_proto::proposed::ReplayEvidence =
        serde_json::from_slice(&kim.fetch(snapshot, &record.replay).await?)?;
    assert_eq!(evidence.actor, *join.actor());
    assert_eq!(evidence.installed.as_ref(), verified.active());
    assert!(evidence.proposals.is_empty() && evidence.successor.is_none());
    let delivery = hermod_e2ee::replay::Delivery {
        attempt: &record.commit.attempt,
        actor: &evidence.actor,
        head: &head,
        wire: &wire,
        sealed_join: Some(&note),
        proposals: &evidence.proposals,
        replacement: evidence.successor.as_ref(),
    };
    assert_eq!(
        kim.device
            .receive_change(&key, &base, &delivery, |_, _| unreachable!())?,
        hermod_e2ee::Applied::Merged
    );
    let updated = kim.fetch(snapshot, &sealed_info).await?;
    assert_eq!(updated, join.object(Object::SealedInfo).unwrap());
    Ok(())
}
