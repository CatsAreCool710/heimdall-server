//! Exercise the same bound transport as a device, with real MLS changes.
use super::*;
use hermod_e2ee::{
    Device,
    membership::Enrollment,
    round::{Base, Draft, Join, Snapshot},
};
use hermod_proto::{
    Reach,
    binding::{Channel, Group, Id, Proof},
    federation::ServerKey,
    keylog::{Discovery, VerifiedProposer},
    keys::DeviceEntry,
    moderation::{Admin, ChannelState, Level, NextRoster},
    objects::{Assembly, Manifest, Object},
    proposed::{Outcome, Position, Reason, Status},
    wire::{Event, Mutation, Request},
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
    async fn upload(&mut self, draft: &Draft) -> Mutation {
        for part in draft.parts() {
            assert!(matches!(
                self.ask(Request::Upload { part }).await,
                Event::Received { .. }
            ));
        }
        draft.authorize(&self.device, &self.proof).unwrap()
    }
    async fn submit(&mut self, draft: &Draft) -> Event {
        let mutation = self.upload(draft).await;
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

struct Prepared {
    kim: Peer,
    sam: Peer,
    // Keep the competing connection open until the end of the test.
    _ana: Peer,
    key: RoomKey,
    channel: Channel,
    verified: VerifiedProposer,
    first: Draft,
    at: Position,
    join: Draft,
}

async fn prepare(server: &Server) -> anyhow::Result<Prepared> {
    let owner = identity(server, "Kim").await?;
    let key = den(server, &owner).await?;
    let scope = Device::open(None).await?.fresh_group(&key, 1)?;
    let mut kim = Peer::connect(server, "Kim", owner, &scope, &key).await?;
    let sam = identity(server, "Sam").await?;
    let mut sam = Peer::connect(server, "Sam", sam, &scope, &key).await?;
    let ana = identity(server, "Ana").await?;
    let mut ana = Peer::connect(server, "Ana", ana, &scope, &key).await?;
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

    // Confirm Kim before Sam prepares a join at the same position.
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
    Ok(Prepared {
        kim,
        sam,
        _ana: ana,
        key,
        channel,
        verified,
        first,
        at: status.current,
        join,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn room_groups_are_kept_in_order() -> anyhow::Result<()> {
    let server = start().await;
    let Prepared {
        mut kim,
        mut sam,
        _ana,
        key,
        channel,
        verified,
        first,
        at,
        join,
    } = prepare(&server).await?;
    let previous = first.head().open(&first.actor().device_key).unwrap();
    let base = Base {
        channel: &channel,
        at: &at,
        installed: verified.active(),
        occupied: std::slice::from_ref(first.actor()),
        previous: Some((first.head(), &previous)),
    };
    let late = kim.device.renew_group(&key, &base, first.actor())?;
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

/// Ignore duplicate state announcements but never skip a commit or receipt.
async fn next_change(ws: &mut Ws) -> RoomEvent {
    wait_room(ws, |e| {
        !matches!(e, RoomEvent::Group { answer }
        if matches!(answer.as_ref(), Event::State { .. }))
    })
    .await
}

async fn talk_and_join(limit_first: bool) -> anyhow::Result<()> {
    let limit = Duration::from_secs(1);
    let server = if limit_first {
        start_with(Config {
            domain: HOST.into(),
            max_talk: limit,
            ..Config::default()
        })
        .await
    } else {
        start().await
    };
    let mut p = prepare(&server).await?;
    let mutation = p.sam.upload(&p.join).await;
    let kim = &mut p.kim.person;
    let sam = &mut p.sam.person;
    let started = std::time::Instant::now();
    kim.ask_to_talk(&p.key, b"", hermod_proto::moderation::VoiceQuality::High)
        .await;
    let RoomEvent::TalkGranted { stream, .. } = next_change(&mut kim.ws).await else {
        panic!("no floor for confirmed member")
    };
    assert!(
        matches!(next_change(&mut sam.ws).await, RoomEvent::TalkStarted{stream: s, ..} if s==stream)
    );
    send_frames(&mut kim.ws, 1, 7).await;
    assert_eq!(recv_audio(&mut sam.ws).await.stream, stream);
    let change = RoomRequest::Group {
        session: Some(p.sam.proof.binding.challenge.session),
        action: Box::new(Request::Submit { mutation }),
    };
    let reason = if limit_first {
        "talk time limit reached"
    } else {
        send_room_as_is(&mut sam.ws, change.clone()).await;
        "Sending is paused until the room's devices finish updating its keys."
    };
    let ended = RoomEvent::TalkEnded {
        room: p.key.id(),
        stream,
        reason: Some(reason.into()),
    };
    assert_eq!(next_change(&mut kim.ws).await, ended);
    assert_eq!(next_change(&mut sam.ws).await, ended);
    if limit_first {
        // A completed turn can be archived in the epoch it used. Both
        // subscriptions see the same record before Sam changes the keys.
        let saved = next_change(&mut kim.ws).await;
        assert_eq!(saved, next_change(&mut sam.ws).await);
        assert!(matches!(saved, RoomEvent::TurnStored { room, turn }
            if room == p.key.id() && turn.epoch == 1 && turn.millis >= 1000));
        send_room_as_is(&mut sam.ws, change).await;
    }
    let answer = next_change(&mut sam.ws).await;
    let RoomEvent::Group { answer } = answer else {
        panic!("expected join receipt, got {answer:?}")
    };
    let Event::Status { status } = *answer else {
        panic!("no join receipt")
    };
    assert_eq!(status.outcome, Outcome::Accepted);
    assert!(status.answers(p.join.attempt(), p.join.submission()));
    assert_eq!(status.current.epoch, 2);
    if limit_first {
        assert!(started.elapsed() < limit + Duration::from_secs(1));
    }
    assert!(
        matches!(next_change(&mut kim.ws).await,RoomEvent::Group{answer}
        if matches!(answer.as_ref(), Event::Commit{head, ..} if head == p.join.head()))
    );
    // No release from Kim. Later packets on the old turn must not get through.
    send_frames(&mut kim.ws, 1, 9).await;
    for peer in [&mut p.kim, &mut p.sam] {
        assert!(
            matches!(peer.ask(Request::Snapshot{position: status.current.clone()}).await,
            Event::Snapshot{position, ..} if position == status.current)
        );
    }
    assert!(p.sam.person.ws.audio.is_empty());
    send_room(
        &mut p.sam.person.ws,
        RoomRequest::Missed {
            room: p.key.id(),
            after: 0,
        },
    )
    .await;
    assert!(
        matches!(next_change(&mut p.sam.person.ws).await, RoomEvent::Missed { turns, .. }
        if turns.len() == usize::from(limit_first))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_revokes_the_floor_before_delivering_the_epoch() -> anyhow::Result<()> {
    talk_and_join(false).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_after_the_time_limit_needs_no_release() -> anyhow::Result<()> {
    talk_and_join(true).await
}
