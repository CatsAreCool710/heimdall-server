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

pub(super) struct Peer {
    pub(super) person: Person,
    pub(super) push_key: Option<String>,
    origin: ServerKey,
    device: Device,
    slot: Enrollment,
    proof: Proof,
}

async fn exchange(ws: &mut Ws, session: Option<Id>, action: Request) -> Event {
    let reading = matches!(action, Request::State { .. });
    let sent = match &action {
        Request::Submit { mutation } => Some(mutation.attempt.clone()),
        _ => None,
    };
    send_room_as_is(
        ws,
        RoomRequest::Group {
            hub: None,
            session,
            action: Box::new(action),
        },
    )
    .await;
    loop {
        match recv_room(ws).await {
            RoomEvent::Group { hub: None, answer } => match *answer {
                // State also arrives unsolicited after confirmation.
                Event::State { .. } if !reading => continue,
                // A confirmed subscriber also gets its own live change before the receipt.
                Event::Commit { record, .. } if Some(&record.commit.attempt) == sent.as_ref() => {
                    continue;
                }
                event => return event,
            },
            RoomEvent::Joined { .. } => continue,
            other => panic!("unexpected reply to a group request {other:?}"),
        }
    }
}

impl Peer {
    pub(super) fn founding_roster(&self, room: &str) -> hermod_proto::moderation::SignedRoster {
        let owner = self.device.secret().unwrap();
        owner.sign_roster(&NextRoster::first(room).roster(vec![Admin {
            address: self.proof.binding.challenge.account.address.clone(),
            key: owner.identity_key(),
            level: Level::Owner,
        }]))
    }

    async fn connect(
        server: &Server,
        name: &str,
        secret: AccountSecret,
        scope: &Group,
        key: &RoomKey,
    ) -> anyhow::Result<Self> {
        let mut peer = Self::bound(server, name, secret, scope, key, None).await?;
        peer.open(key).await;
        Ok(peer)
    }
    async fn bound(
        server: &Server,
        name: &str,
        secret: AccountSecret,
        scope: &Group,
        key: &RoomKey,
        remember: Option<&str>,
    ) -> anyhow::Result<Self> {
        assert_eq!(key.id(), scope.room);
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
        assert!(server.db.set_device_list(user, 1, &list, 0, &[]).await?);
        Self::registered(server, name, secret, scope, device, &list, remember).await
    }

    async fn registered(
        server: &Server,
        name: &str,
        secret: AccountSecret,
        scope: &Group,
        mut device: Device,
        list: &hermod_proto::SignedDeviceList,
        remember: Option<&str>,
    ) -> anyhow::Result<Self> {
        let (mut ws, welcome) = first_reply(
            &server.url,
            password_login(name, remember, Some(device.id())),
        )
        .await;
        let ServerMessage::Welcome {
            server_keys,
            push_key,
            ..
        } = welcome
        else {
            unreachable!()
        };
        let origin = server_keys.into_iter().find(|k| k.valid_at(now())).unwrap();
        let login = challenge(&mut ws).await;
        let (slot, proof) = bind_slot(&mut ws, &mut device, scope, list).await?;
        let person = Person {
            ws,
            name: name.to_string(),
            challenge: login,
            secret: Some(secret),
        };
        Ok(Self {
            person,
            push_key,
            origin,
            device,
            slot,
            proof,
        })
    }
    async fn unsubscribed(mut self, server: &Server, key: &RoomKey) -> anyhow::Result<Person> {
        send_room(&mut self.person.ws, RoomRequest::Leave { room: key.id() }).await;
        self.refresh_binding(server, key).await?;
        self.person.secret = None;
        Ok(self.person)
    }
    async fn refresh_binding(&mut self, server: &Server, key: &RoomKey) -> anyhow::Result<()> {
        let user = server.db.find_user(&self.person.name).await?.unwrap();
        let list = server.db.device_list(user.id).await?.unwrap();
        let Event::Challenge { challenge: ch } =
            self.ask(Request::Challenge { room: key.id() }).await
        else {
            panic!("missing renewal challenge")
        };
        let proof = self.slot.proof(&self.device, HOST, &ch, &list)?;
        assert!(
            matches!(self.ask(Request::Bind{proof:Box::new(proof.clone())}).await,Event::Bound{session,expires} if session==ch.session && expires==ch.expires)
        );
        self.proof = proof;
        Ok(())
    }
    pub(super) async fn open(&mut self, key: &RoomKey) {
        let secret = self.person.secret.take();
        self.person.open(key).await;
        self.person.secret = secret;
    }
    async fn discover(&mut self) -> VerifiedProposer {
        let lookup = Discovery::begin(HOST, None, None, now()).unwrap();
        let Event::Proposer { proof } = self
            .ask(Request::Proposer {
                lookup: lookup.request().clone(),
            })
            .await
        else {
            panic!("missing logged key")
        };
        lookup
            .verify(&proof, &self.origin.origin(HOST), now())
            .unwrap()
    }
    async fn join(
        &mut self,
        key: &RoomKey,
        base: &Base<'_>,
        first: &Draft,
        note: &[u8],
    ) -> anyhow::Result<Draft> {
        let Event::State { state } = self.ask(Request::State { room: key.id() }).await else {
            panic!("missing join state")
        };
        let Event::Snapshot {
            position,
            snapshot,
            tree,
            sealed_info,
            head,
            signer_leaf,
        } = self
            .ask(Request::Snapshot {
                position: base.at.clone(),
            })
            .await
        else {
            panic!("missing tree")
        };
        assert_eq!(&position, base.at);
        assert_eq!(signer_leaf, first.actor().leaf);
        assert_eq!(head, *first.head());
        let info = self.fetch(snapshot, &sealed_info).await?;
        assert_eq!(info, first.object(Object::SealedInfo).unwrap());
        let tree = self.fetch(snapshot, &tree).await?;
        self.device.join_group(
            key,
            base,
            &self.slot,
            Join {
                snapshot: Snapshot {
                    info: &info,
                    tree: &tree,
                },
                note,
                origin: &self.origin.origin(HOST),
                state: &state,
            },
        )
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

async fn bind_slot(
    ws: &mut Ws,
    device: &mut Device,
    scope: &Group,
    list: &hermod_proto::SignedDeviceList,
) -> anyhow::Result<(Enrollment, Proof)> {
    let Event::Challenge { challenge: ch } = exchange(
        ws,
        None,
        Request::Challenge {
            room: scope.room.clone(),
        },
    )
    .await
    else {
        panic!("no room challenge")
    };
    let slot = device.enroll(&ch.account, scope)?;
    let proof = slot.proof(device, HOST, &ch, list)?;
    assert!(
        matches!(exchange(ws,None,Request::Bind{proof:Box::new(proof.clone())}).await,Event::Bound{session, expires} if session==ch.session && expires==ch.expires)
    );
    Ok((slot, proof))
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
    let account = server.db.find_user("Kim").await?.unwrap();
    let kim = account.id;
    if account.role.is_none() {
        assert!(server.db.set_admin("Kim", true).await?);
    }
    assert!(
        server
            .db
            .create_channel("den", HOST, &staff, kim, Reach::Local)
            .await?
            .unwrap()
            .is_some()
    );
    if account.role.is_none() {
        assert!(server.db.set_admin("Kim", false).await?);
    }
    Ok(key)
}

pub(super) struct JoinedPair {
    pub(super) kim: Peer,
    pub(super) sam: Peer,
    pub(super) key: RoomKey,
    installed: VerifiedProposer,
    channel: Channel,
    position: Position,
    places: Vec<hermod_proto::binding::Admission>,
    last: Draft,
}

impl JoinedPair {
    pub(super) fn welcome(&mut self, plain: &[u8]) -> anyhow::Result<Vec<u8>> {
        let (epoch, sealed) = self.kim.device.seal_welcome(&self.key.id(), plain)?;
        assert_eq!(epoch, self.position.epoch);
        assert_ne!(sealed, plain);
        assert_eq!(
            self.sam
                .device
                .open_welcome(&self.key.id(), epoch, &sealed)
                .as_deref(),
            Some(plain)
        );
        Ok(sealed)
    }

    async fn renewal(&mut self) -> anyhow::Result<Draft> {
        let room = self.key.id();
        let Event::State { state } = self.kim.ask(Request::State { room }).await else {
            panic!("no current state")
        };
        let current = state.open(&self.kim.origin.key).unwrap().position;
        assert_eq!(current.group, self.position.group);
        assert_eq!(current.epoch, self.position.epoch);
        self.position = current;
        let previous = self
            .last
            .head()
            .open(&self.last.actor().device_key)
            .unwrap();
        let base = Base {
            at: &self.position,
            channel: &self.channel,
            installed: self.installed.active(),
            occupied: &self.places,
            previous: Some((self.last.head(), &previous)),
        };
        self.kim
            .device
            .synchronize(&base, &self.kim.origin.origin(HOST), &state, |_, _| false)?;
        self.kim
            .device
            .renew_group(&self.key, &base, &self.places[0])
    }

    pub(super) async fn renew(&mut self) -> anyhow::Result<u64> {
        let change = self.renewal().await?;
        let status = self.kim.commit(&change).await?;
        self.position = status.current;
        self.last = change;
        Ok(self.position.epoch)
    }

    pub(super) async fn before_move(
        &mut self,
        new: &RoomKey,
    ) -> anyhow::Result<(Vec<u8>, Mutation)> {
        let plain = serde_json::to_vec(&hermod_proto::MoveNote {
            key: new.to_bytes().to_vec(),
            pass: None,
        })?;
        let (epoch, note) = self.kim.device.seal_move(&self.key.id(), &plain)?;
        assert_eq!(epoch, self.position.epoch);
        assert!(self.sam.device.open_move(&self.key.id(), epoch, &note) == Some(plain));
        let change = self.renewal().await?;
        Ok((note, self.kim.upload(&change).await))
    }

    pub(super) async fn moved(&mut self, late: Mutation) -> anyhow::Result<RoomRequest> {
        let room = self.key.id();
        let Event::MoveReplay { window } = self.kim.ask(Request::State { room }).await else {
            panic!("missing replay window")
        };
        assert_eq!(window.position, self.position);
        let last = self.last.attempt();
        let previous = Position {
            group: last.group.clone(),
            epoch: last.base,
            revision: last.revision,
            control_revision: last.control_revision,
        };
        let request = window
            .next(&self.channel, &previous, self.position.epoch)
            .unwrap();
        let Event::Commit { record, head } = self.kim.ask(request.clone()).await else {
            panic!("missing last change")
        };
        assert_eq!(head, *self.last.head());
        let manifest = record.fetch(Object::Commit).unwrap();
        let wire = self.kim.fetch(window.snapshot, &manifest).await?;
        assert_eq!(wire, self.last.object(Object::Commit).unwrap());
        // Even an authorized change uploaded before the move cannot
        // advance the old room once the redirect has committed.
        let session = Some(self.kim.proof.binding.challenge.session);
        send_room_as_is(
            &mut self.kim.person.ws,
            RoomRequest::Group {
                hub: None,
                session,
                action: Box::new(Request::Submit { mutation: late }),
            },
        )
        .await;
        error_saying(&mut self.kim.person.ws, "current device").await;
        assert!(
            matches!(self.kim.ask(Request::State {room:self.key.id()}).await,Event::MoveReplay{window:again} if again==window)
        );
        Ok(RoomRequest::Group {
            hub: None,
            session,
            action: Box::new(request),
        })
    }

    // A later connection must prove the same authenticated account and
    // device. An unrelated account cannot request a contact's history.
    pub(super) async fn later(&self, server: &Server) -> anyhow::Result<Person> {
        let mut ana = connect(&server.url, "Ana").await;
        let stolen = ana.open_request(&self.key, None);
        send_room(&mut ana.ws, stolen).await;
        error_saying(&mut ana.ws, "do not have access").await;
        let device = &self.sam.device;
        let (mut ws, _) = login_as(&server.url, "Sam", device.id()).await;
        let login = challenge(&mut ws).await;
        let user = server.db.find_user("Sam").await?.unwrap().id;
        let list = server.db.device_list(user).await?.unwrap();
        let Event::Challenge { challenge: ch } = exchange(
            &mut ws,
            None,
            Request::Challenge {
                room: self.key.id(),
            },
        )
        .await
        else {
            panic!("no challenge")
        };
        let proof = self.sam.slot.proof(device, HOST, &ch, &list)?;
        assert!(
            matches!(exchange(&mut ws,None,Request::Bind{proof:Box::new(proof)}).await,Event::Bound{session,..} if session==ch.session)
        );
        let mut person = Person {
            ws,
            challenge: login,
            name: "Sam".into(),
            secret: None,
        };
        person.open(&self.key).await;
        Ok(person)
    }
}

pub(super) async fn signed_contact(server: &Server) -> anyhow::Result<JoinedPair> {
    use hermod_proto::{contact::Pair, moderation::first_link};
    let key = RoomKey::random();
    let scope = Device::open(None).await?.fresh_group(&key, 1)?;
    let owner = identity(server, "Kim").await?;
    let peer = identity(server, "Sam").await?;
    let mut kim = Peer::bound(server, "Kim", owner.clone(), &scope, &key, Some("Phone")).await?;
    kim.open(&key).await;
    let mut sam = Peer::bound(server, "Sam", peer.clone(), &scope, &key, None).await?;
    let verified = kim.discover().await;
    let Event::Preparation {
        channel: None,
        generation: 1,
        revision,
        control_revision,
        frozen: None,
        ..
    } = kim.ask(Request::State { room: key.id() }).await
    else {
        panic!("missing contact start")
    };
    let channel = Channel {
        host: HOST.into(),
        creation: Id::fresh(),
        origin_hash: first_link(&key.id()),
    };
    let position = Position {
        group: scope,
        epoch: 0,
        revision,
        control_revision,
    };
    let occupied = [kim.slot.admission(0, Some(0))?];
    let initial = Base {
        channel: &channel,
        at: &position,
        installed: verified.active(),
        occupied: &occupied,
        previous: None,
    };
    let first = kim.device.start_group(&key, &initial, &kim.slot)?;
    let created = kim.commit(&first).await?;
    // Knowing the key while the invitation is pending does not suffice.
    let open = sam.person.open_request(&key, None);
    send_room(&mut sam.person.ws, open).await;
    error_saying(&mut sam.person.ws, "do not have access").await;
    let pair = Pair {
        inviter: kim.proof.binding.challenge.account.clone(),
        recipient: sam.proof.binding.challenge.account.clone(),
        room: key.id(),
        channel: channel.clone(),
        generation: 1,
    };
    let offer = owner.offer_contact(&pair).unwrap();
    let grant = peer.accept_contact(&pair, &offer).unwrap();
    let Event::ContactConfirmed { confirmed } = sam
        .ask(Request::ConfirmContact {
            agreement: Box::new(grant.clone()),
        })
        .await
    else {
        panic!("no contact receipt")
    };
    assert!(confirmed.verified(&pair, &sam.origin.origin(HOST), now()));
    assert_eq!(confirmed.agreement, grant);
    assert!(
        matches!(kim.ask(Request::ContactStatus{invitation:offer.digest()}).await,
        Event::ContactConfirmed{confirmed:other} if other==confirmed)
    );
    sam.open(&key).await;
    let prev = first.head().open(&first.actor().device_key).unwrap();
    let base = Base {
        at: &created.current,
        previous: Some((first.head(), &prev)),
        ..initial
    };
    let join = sam.join(&key, &base, &first, b"").await?;
    let accepted = sam.commit(&join).await?;
    assert_eq!(accepted.current.epoch, 2);
    // No subscription was confirmed while the pair was pending.
    assert!(
        matches!(recv_room(&mut kim.person.ws).await,RoomEvent::Joined{room,..} if room==key.id())
    );
    let incoming = hermod_e2ee::replay::Delivery {
        attempt: join.attempt(),
        actor: join.actor(),
        head: join.head(),
        wire: join.object(Object::Commit).unwrap(),
        sealed_join: join.object(Object::SealedJoin),
        proposals: &[],
        replacement: None,
    };
    assert_eq!(
        kim.device
            .receive_change(&key, &base, &incoming, |_, _| unreachable!())?,
        hermod_e2ee::Applied::Merged
    );
    Ok(JoinedPair {
        kim,
        sam,
        key,
        channel,
        position: accepted.current,
        installed: verified,
        places: vec![first.actor().clone(), join.actor().clone()],
        last: join,
    })
}

/// An authenticated directory write can reach an offline device's
/// place. Room subscriptions and account membership alone cannot
/// identify a device to remove.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_list_targets_only_the_exact_occupied_places() -> anyhow::Result<()> {
    use hermod_proto::keys::DeviceEntry;
    let server = start().await;
    let mut pair = signed_contact(&server).await?;
    // Confirm Kim's subscription. Sam is no longer connected to this
    // group when the account signs a replacement list.
    assert_eq!(pair.renew().await?, 3);
    let JoinedPair {
        mut kim,
        sam,
        key,
        installed,
        channel,
        position,
        places,
        last,
    } = pair;
    let room = key.id();
    let secret = sam.person.secret.clone().unwrap();
    let old_device = sam.device.id().to_owned();
    drop(sam);
    wait_room(
        &mut kim.person.ws,
        |e| matches!(e, RoomEvent::Left{room:r,..} if r==&room),
    )
    .await;

    let mut phone = Device::open(None).await?;
    phone.bind("sam@example.org").await?;
    phone.set_secret(secret.clone()).await?;
    assert_ne!(phone.id(), old_device);
    let (mut ws, _) = login_as(&server.url, "Sam", phone.id()).await;
    let mut replacement = Person {
        challenge: challenge(&mut ws).await,
        ws,
        name: "Sam".into(),
        secret: None,
    };
    // The replacement has the public room open but has never joined
    // its MLS group. In particular, nobody in that room needs this list.
    server.db.set_admin("Sam", true).await?;
    let public = plain_channel(&server.db, &mut replacement, "Hiking").await;
    let list = secret.sign_device_list(
        "sam@example.org",
        2,
        vec![DeviceEntry {
            device: phone.id().into(),
            key: phone.device_key(),
        }],
    );
    for _ in 0..2 {
        send(
            &mut replacement.ws,
            ClientMessage::SetDeviceList { list: list.clone() },
        )
        .await;
        wait_for(&mut replacement.ws, |m| {
            matches!(m, ServerMessage::Devices { .. }).then_some(())
        })
        .await;
    }
    assert!(server.db.dues(&public.id()).await?.is_empty());
    assert!(server.db.dues(&room).await?.is_empty());

    let pushed = wait_room(&mut kim.person.ws,|e| matches!(e,
        RoomEvent::Group {hub:None, answer} if matches!(answer.as_ref(),Event::State{state} if state.open(&kim.origin.key).is_some_and(|s| s.held))
    )).await;
    let RoomEvent::Group { hub: None, answer } = pushed else {
        unreachable!()
    };
    let Event::State { state } = *answer else {
        unreachable!()
    };
    let held = state.open(&kim.origin.key).unwrap();
    assert_eq!(held.position.group, position.group);
    assert_eq!(held.position.epoch, position.epoch);
    assert_eq!(held.position.revision, position.revision + 1);
    assert_eq!(held.proposals.len(), 1);
    let target = &held.proposals[0].target;
    assert_eq!(target.place, places[1]);
    assert_eq!(target.place.device, old_device);
    assert!(target.overlaps.is_empty());
    assert_eq!(held.available.len(), 1);
    assert_eq!(held.available[0].id, target.cause);
    assert!(
        held.available[0]
            .source
            .covers_delisting(&target.place, &list)
    );
    let RoomEvent::Group { hub: None, answer } = recv_room(&mut kim.person.ws).await else {
        panic!("missing nomination")
    };
    let Event::Nominated { nomination } = *answer else {
        panic!("expected nomination after signed state")
    };
    assert!(nomination.for_device(&kim.proof.binding, &places[0], now()));
    assert_eq!(nomination.batch, held.batch);
    assert_eq!(nomination.position, held.position);
    let previous = last.head().open(&last.actor().device_key).unwrap();
    let base = Base {
        channel: &channel,
        at: &held.position,
        installed: installed.active(),
        occupied: &places,
        previous: Some((last.head(), &previous)),
    };
    kim.device
        .synchronize(&base, &kim.origin.origin(HOST), &state, |_, _| false)?;
    assert!(kim.device.renew_group(&key, &base, &places[0]).is_err());
    let draft = kim
        .device
        .carry_batch(&key, &base, &places[0], true, |p, e| {
            p == &places[1] && e.source.covers_delisting(p, &list)
        })?;
    let done = kim.commit(&draft).await?;
    assert_eq!(done.current.epoch, position.epoch + 1);
    let Event::State { state } = kim.ask(Request::State { room }).await else {
        panic!("no settled state")
    };
    let settled = state.open(&kim.origin.key).unwrap();
    assert_eq!(settled.position, done.current);
    assert!(!settled.held && settled.proposals.is_empty());
    assert!(settled.matches_roster(&places[..1]));
    assert!(kim.person.ws.dues.is_empty());
    assert!(replacement.ws.dues.is_empty());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commits_are_rate_limited_per_account() -> anyhow::Result<()> {
    let server = start().await;
    let mut pair = signed_contact(&server).await?;
    let base = pair.position.epoch;
    // The governor permits 30 at once and replenishes one slot every
    // two seconds. Signed renewals take time. Bound every acceptance
    // and the first refusal against the actual interval of submission.
    let mut start = None;
    let mut first_reply = None;
    let mut accepted = 0;
    loop {
        // Publication wakes an expired subscriber with a challenge
        // before its receipt. Keep this real device authenticated
        // throughout the run. Renew once even on a fast machine to
        // prove that a different binding cannot reset the quota.
        if accepted == 15 || pair.kim.proof.binding.challenge.expires <= now() + 15 {
            let previous = pair.kim.proof.binding.challenge.session;
            pair.kim.refresh_binding(&server, &pair.key).await?;
            assert_ne!(pair.kim.proof.binding.challenge.session, previous);
        }
        let draft = pair.renewal().await?;
        let mutation = pair.kim.upload(&draft).await;
        let before = std::time::Instant::now();
        let earliest = *start.get_or_insert(before);
        let answer = pair.kim.ask(Request::Submit { mutation }).await;
        let after = std::time::Instant::now();
        let latest = *first_reply.get_or_insert(after);
        match answer {
            Event::Status { status } => {
                assert!(status.answers(draft.attempt(), draft.submission()));
                assert_eq!(status.outcome, Outcome::Accepted);
                accepted += 1;
                assert!(accepted <= 30 + after.duration_since(earliest).as_secs() / 2);
                assert!(accepted <= 64, "no limit");
                assert_eq!(status.current.epoch, base + accepted);
                assert!(pair.kim.device.settle(&status)?);
                pair.position = status.current;
                pair.last = draft;
            }
            Event::Refused { request, reason } => {
                assert_eq!(reason, Reason::Unavailable);
                assert_eq!(request, draft.submission());
                assert!(accepted >= 30 + before.duration_since(latest).as_secs() / 2);
                break;
            }
            _ => panic!("unexpected renewal answer"),
        }
    }
    let Event::Status { status } = pair
        .kim
        .ask(Request::Status {
            attempt: pair.last.attempt().clone(),
            submission: pair.last.submission(),
        })
        .await
    else {
        panic!("quota hid the receipt")
    };
    assert_eq!(status.current.epoch, base + accepted);
    Ok(())
}

pub(super) async fn contact(server: &Server) -> (Person, Person, RoomKey) {
    let pair = signed_contact(server).await.unwrap();
    (pair.kim.person, pair.sam.person, pair.key)
}

struct Prepared {
    kim: Peer,
    sam: Peer,
    // Keep the competing connection open until the end of the test.
    _ana: Option<Peer>,
    key: RoomKey,
    channel: Channel,
    verified: VerifiedProposer,
    first: Draft,
    at: Position,
    join: Draft,
}

struct FirstChange {
    kim: Peer,
    key: RoomKey,
    channel: Channel,
    verified: VerifiedProposer,
    at: Position,
    first: Draft,
}

/// Bind a real device before opening the channel. A move needs the
/// policy signer's own place in the group, even for a channel Admin.
pub(super) async fn founder(
    server: &Server,
    name: &str,
    actor: &ChannelAdmin,
    key: &RoomKey,
) -> Peer {
    let scope = Device::open(None)
        .await
        .unwrap()
        .fresh_group(key, 1)
        .unwrap();
    Peer::bound(server, name, actor.0.clone(), &scope, key, None)
        .await
        .unwrap()
}

impl Peer {
    /// Commit the starting epoch and keep using the same connection.
    pub(super) async fn begin(self, key: &RoomKey) -> Person {
        self.activated(key).await.person
    }

    pub(super) async fn hiking(server: &Server, admin: &ChannelAdmin) -> (Self, RoomKey) {
        let hiking = RoomKey::for_channel("Hiking", HOST, Reach::Local);
        let mut peer = founder(server, "Kim", admin, &hiking).await;
        let roster = peer.founding_roster(&hiking.id());
        send_room(
            &mut peer.person.ws,
            RoomRequest::ChannelCreate {
                name: "Hiking".into(),
                federated: false,
                roster,
                rules: None,
            },
        )
        .await;
        assert!(matches!(
            recv_room(&mut peer.person.ws).await,
            RoomEvent::Channel { created: true, .. }
        ));
        peer.open(&hiking).await;
        (peer.activated(&hiking).await, hiking)
    }

    pub(super) async fn activated(self, key: &RoomKey) -> Self {
        let scope = self.slot.admission(0, Some(0)).unwrap().group;
        let FirstChange { mut kim, first, .. } =
            draft_start(self, key.clone(), scope).await.unwrap();
        let saved = kim.commit(&first).await.unwrap();
        assert_eq!(saved.current.epoch, 1);
        kim
    }

    pub(super) async fn bind_new(&mut self, server: &Server, key: &RoomKey) -> anyhow::Result<()> {
        let scope = self.device.fresh_group(key, 1)?;
        self.bind_again(server, &scope).await
    }

    async fn bind_again(&mut self, server: &Server, scope: &Group) -> anyhow::Result<()> {
        let user = server.db.find_user(&self.person.name).await?.unwrap();
        let list = server.db.device_list(user.id).await?.unwrap();
        (self.slot, self.proof) =
            bind_slot(&mut self.person.ws, &mut self.device, scope, &list).await?;
        Ok(())
    }

    pub(super) async fn state_denied(&mut self, key: &RoomKey) {
        send_room_as_is(
            &mut self.person.ws,
            RoomRequest::Group {
                hub: None,
                session: Some(self.proof.binding.challenge.session),
                action: Box::new(Request::State { room: key.id() }),
            },
        )
        .await;
        error_saying(&mut self.person.ws, "current device, channel and account").await;
    }

    pub(super) async fn check_start(&mut self, key: &RoomKey) {
        let Event::State { state } = self.ask(Request::State { room: key.id() }).await else {
            panic!("lost group")
        };
        let signed = state.open(&self.origin.key).unwrap();
        assert_eq!(signed.position.epoch, 1);
        let actor = self.slot.admission(0, Some(0)).unwrap();
        assert_eq!(signed.position.group, actor.group);
        assert!(signed.matches_roster(&[actor]));
    }
    async fn rejected_start(&mut self, first: &Draft) {
        let mutation = self.upload(first).await;
        send_room_as_is(
            &mut self.person.ws,
            RoomRequest::Group {
                hub: None,
                session: Some(self.proof.binding.challenge.session),
                action: Box::new(Request::Submit { mutation }),
            },
        )
        .await;
        error_saying(&mut self.person.ws, "current device, channel and account").await;
    }
}

/// The host derives closability from channel authority. Even a
/// correctly signed contact start cannot replace a channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn channels_cannot_be_started_as_contacts() -> anyhow::Result<()> {
    use hermod_proto::moderation::first_link;
    for private in [false, true] {
        let server = start().await;
        server.db.set_admin("Kim", true).await?;
        let admin = ChannelAdmin::named(&server.db, "Kim").await;
        let key = if private {
            RoomKey::random()
        } else {
            RoomKey::for_channel("Hiking", HOST, Reach::Local)
        };
        let mut kim = founder(&server, "Kim", &admin, &key).await;
        if private {
            kims_channel(&mut kim.person, &key).await;
        } else {
            let roster =
                NextRoster::first(&key.id()).roster(vec![staff(&admin, "kim", Level::Owner)]);
            send_room(
                &mut kim.person.ws,
                RoomRequest::ChannelCreate {
                    name: "Hiking".into(),
                    federated: false,
                    roster: admin.0.sign_roster(&roster),
                    rules: None,
                },
            )
            .await;
            assert!(matches!(
                recv_room(&mut kim.person.ws).await,
                RoomEvent::Channel { created: true, .. }
            ));
            kim.open(&key).await;
        }
        let verified = kim.discover().await;
        let occupied = [kim.slot.admission(0, Some(0))?];
        let base = Base {
            channel: &Channel {
                host: HOST.into(),
                creation: Id::fresh(),
                origin_hash: first_link(&key.id()),
            },
            at: &Position {
                group: occupied[0].group.clone(),
                epoch: 0,
                revision: 1,
                control_revision: 0,
            },
            installed: verified.active(),
            occupied: &occupied,
            previous: None,
        };
        let forged = kim.device.start_group(&key, &base, &kim.slot)?;
        kim.rejected_start(&forged).await;
        assert!(server.db.room_epoch(&key.id()).await?.is_none());
        assert!(server.db.channel_by_room(&key.id()).await?.is_some());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_without_an_admission_cannot_start_a_private_group() -> anyhow::Result<()> {
    let server = start().await;
    let owner = ChannelAdmin::named(&server.db, "Kim").await;
    let actor = ChannelAdmin::named(&server.db, "Ana").await;
    let mut kim = connect(&server.url, "Kim").await;
    let key = RoomKey::random();
    let room = key.id();
    let roster = NextRoster::first(&room).roster(vec![
        staff(&owner, "kim", Level::Owner),
        staff(&actor, "ana", Level::Admin),
    ]);
    send_room(
        &mut kim.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            federated: false,
            room: room.clone(),
            roster: owner.0.sign_roster(&roster),
            rules: None,
        },
    )
    .await;
    assert!(matches!(
        recv_room(&mut kim.ws).await,
        RoomEvent::PrivateChannel { .. }
    ));
    let mut peer = founder(&server, "Ana", &actor, &key).await;
    peer.open(&key).await;
    let id = server.db.find_user("Ana").await?.unwrap().id;
    assert!(server.db.is_member(&room, id).await?);
    let scope = peer.slot.admission(0, Some(0))?.group;
    let FirstChange {
        kim: mut ana,
        first,
        ..
    } = draft_start(peer, key, scope).await?;
    ana.rejected_start(&first).await;
    assert!(server.db.room_epoch(&room).await?.is_none());
    Ok(())
}

async fn first_change(server: &Server) -> anyhow::Result<FirstChange> {
    let owner = identity(server, "Kim").await?;
    let key = den(server, &owner).await?;
    let scope = Device::open(None).await?.fresh_group(&key, 1)?;
    let kim = Peer::connect(server, "Kim", owner, &scope, &key).await?;
    draft_start(kim, key, scope).await
}

async fn draft_start(mut kim: Peer, key: RoomKey, scope: Group) -> anyhow::Result<FirstChange> {
    let verified = kim.discover().await;
    let Event::Preparation {
        channel: Some(channel),
        generation: 1,
        revision,
        control_revision,
        frozen: None,
        ..
    } = kim.ask(Request::State { room: key.id() }).await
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
    Ok(FirstChange {
        kim,
        key,
        channel,
        verified,
        at,
        first,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_needs_the_whole_tree_for_this_attempt() -> anyhow::Result<()> {
    use hermod_proto::{MAX_TREE, TREE_PART, objects::Transfer};
    let server = start().await;
    let FirstChange {
        mut kim,
        key,
        first,
        ..
    } = first_change(&server).await?;
    let mutation = first.authorize(&kim.device, &kim.proof).unwrap();
    let missing = || Request::Submit {
        mutation: mutation.clone(),
    };
    assert!(matches!(kim.ask(missing()).await,
        Event::Refused { reason: Reason::MissingProof, request } if request == first.submission()));
    let tree = first
        .parts()
        .find(|p| p.manifest.object == Object::PublicTree)
        .unwrap();
    // An oversized or corrupt part must fail before any bytes are
    // passed to OpenMLS. A complete object must match the signed hash.
    for len in [0, TREE_PART + 1] {
        let mut bad = tree.clone();
        bad.bytes.resize(len, 0);
        assert!(matches!(
            kim.ask(Request::Upload { part: bad }).await,
            Event::Refused {
                reason: Reason::Invalid,
                ..
            }
        ));
    }
    let mut corrupt = tree.clone();
    corrupt.bytes[0] ^= 1;
    assert!(matches!(
        kim.ask(Request::Upload { part: corrupt }).await,
        Event::Refused {
            reason: Reason::Invalid,
            ..
        }
    ));
    let mut oversize = tree.clone();
    oversize.manifest.length = u32::try_from(MAX_TREE + 1)?;
    send_room_as_is(
        &mut kim.person.ws,
        RoomRequest::Group {
            hub: None,
            session: Some(kim.proof.binding.challenge.session),
            action: Box::new(Request::Upload { part: oversize }),
        },
    )
    .await;
    error_saying(&mut kim.person.ws, "current device").await;
    let bytes = vec![7; TREE_PART * 2 + 5];
    let mut part = tree.clone();
    part.manifest = Manifest::describe(
        first.attempt().clone(),
        Transfer::Submit,
        Object::PublicTree,
        &bytes,
    )
    .unwrap();
    for (index, chunk) in bytes.chunks(TREE_PART).enumerate() {
        part.index = index.try_into()?;
        part.bytes = chunk.to_vec();
        for _ in 0..2 {
            assert!(matches!(
                kim.ask(Request::Upload { part: part.clone() }).await,
                Event::Received { .. }
            ));
        }
        if index == 0 {
            let mut other = part.clone();
            other.manifest.scope.attempt = Id::fresh();
            assert!(matches!(
                kim.ask(Request::Upload { part: other }).await,
                Event::Refused {
                    reason: Reason::Conflict,
                    ..
                }
            ));
        }
        assert!(matches!(
            kim.ask(missing()).await,
            Event::Refused {
                reason: Reason::MissingProof,
                ..
            }
        ));
    }
    // A conflicting part clears the staged bytes. Withhold just the
    // real tree and check that all the other objects are insufficient.
    assert!(matches!(
        kim.ask(Request::Upload { part: tree }).await,
        Event::Refused {
            reason: Reason::Conflict,
            ..
        }
    ));
    for part in first
        .parts()
        .filter(|p| p.manifest.object != Object::PublicTree)
    {
        assert!(matches!(
            kim.ask(Request::Upload { part }).await,
            Event::Received { .. }
        ));
    }
    assert!(matches!(
        kim.ask(missing()).await,
        Event::Refused {
            reason: Reason::MissingProof,
            ..
        }
    ));
    assert!(matches!(
        kim.ask(Request::State { room: key.id() }).await,
        Event::Preparation { .. }
    ));
    let saved = kim.commit(&first).await?;
    let Event::Snapshot {
        tree,
        sealed_info,
        snapshot,
        ..
    } = kim
        .ask(Request::Snapshot {
            position: saved.current,
        })
        .await
    else {
        panic!("missing accepted tree")
    };
    assert_eq!(
        kim.fetch(snapshot, &sealed_info).await?,
        first.object(Object::SealedInfo).unwrap()
    );
    let encoded = kim.fetch(snapshot, &tree).await?;
    assert!(!encoded.is_empty());
    Ok(())
}

/// Public state accumulated from successful changes. Keep each device's
/// account and session separate from this shared test fixture.
pub(super) struct Active {
    channel: Channel,
    verified: VerifiedProposer,
    last: Draft,
    places: Vec<hermod_proto::binding::Admission>,
    position: Position,
}

impl Active {
    async fn create(start: FirstChange) -> anyhow::Result<(Self, Peer)> {
        let FirstChange {
            mut kim,
            channel,
            verified,
            first,
            ..
        } = start;
        let position = kim.commit(&first).await?.current;
        let places = vec![first.actor().clone()];
        Ok((
            Self {
                channel,
                verified,
                last: first,
                places,
                position,
            },
            kim,
        ))
    }

    pub(super) async fn begin(peer: Peer, key: &RoomKey) -> anyhow::Result<(Self, Person)> {
        let scope = peer.slot.admission(0, Some(0))?.group;
        let start = draft_start(peer, key.clone(), scope).await?;
        let (group, peer) = Self::create(start).await?;
        Ok((group, peer.person))
    }

    async fn admit(&mut self, peer: &mut Peer, key: &RoomKey, note: &[u8]) -> anyhow::Result<()> {
        let Event::State { state } = peer.ask(Request::State { room: key.id() }).await else {
            panic!("missing state before joining")
        };
        let current = state.open(&peer.origin.key).unwrap();
        assert!(!current.held && current.matches_roster(&self.places));
        assert_eq!(current.position.group, self.position.group);
        assert_eq!(current.position.epoch, self.position.epoch);
        let previous = self
            .last
            .head()
            .open(&self.last.actor().device_key)
            .unwrap();
        let base = Base {
            channel: &self.channel,
            at: &current.position,
            installed: self.verified.active(),
            occupied: &self.places,
            previous: Some((self.last.head(), &previous)),
        };
        let join = peer.join(key, &base, &self.last, note).await?;
        let status = peer.commit(&join).await?;
        assert_eq!(status.current.epoch, self.position.epoch + 1);
        self.position = status.current;
        self.places.push(join.actor().clone());
        self.last = join;
        Ok(())
    }

    pub(super) async fn public(
        &mut self,
        server: &Server,
        key: &RoomKey,
        name: &str,
        actor: &ChannelAdmin,
    ) -> anyhow::Result<Person> {
        let mut peer =
            Peer::connect(server, name, actor.0.clone(), &self.position.group, key).await?;
        self.admit(&mut peer, key, b"").await?;
        Ok(peer.person)
    }

    pub(super) async fn invited(
        &mut self,
        server: &Server,
        key: &RoomKey,
        name: &str,
        ticket: &hermod_proto::JoinTicket,
        listener: bool,
    ) -> anyhow::Result<Person> {
        let secret = identity(server, name).await?;
        let mut peer = Peer::bound(server, name, secret, &self.position.group, key, None).await?;
        let accept = peer.person.accept(key, ticket, 0, listener).unwrap();
        let RoomEvent::Opened {
            ticket: Some(record),
            ..
        } = open_signed(&mut peer.person, key, Some(accept.clone())).await
        else {
            panic!("missing ticket")
        };
        assert!(record.fits(&accept));
        if listener {
            let event = recv_room(&mut peer.person.ws).await;
            assert!(
                matches!(event, RoomEvent::Passes{listeners,..} if listeners==[accept.clone()])
            );
        }
        let note = hermod_proto::JoinNote {
            ticket: Some(record),
            accept: Some(accept),
        };
        self.admit(&mut peer, key, &note.to_bytes()).await?;
        Ok(peer.person)
    }

    pub(super) fn action(
        &self,
        by: &ChannelAdmin,
        who: &str,
        kind: ActionKind,
    ) -> SignedChannelAction {
        let at = &self.position;
        by.0.sign_channel_action(
            &at.group.room,
            (&at.group.group, at.epoch),
            who,
            kind,
            now() as u64,
        )
    }
}

/// Give each connection a real place before testing subscription,
/// fan-out or speech. Leave the subscription and bind again with the
/// same credential so the test still exercises Open and presence.
pub(super) async fn speakers<const N: usize>(
    server: &Server,
    names: [&str; N],
) -> anyhow::Result<([Person; N], RoomKey)> {
    assert_eq!(names.first(), Some(&"Kim"));
    let start = first_change(server).await?;
    let key = start.key.clone();
    let (mut group, kim) = Active::create(start).await?;
    let mut people = vec![kim.unsubscribed(server, &key).await?];
    let mut planned = Vec::new();
    for name in names.into_iter().skip(1) {
        let mut device = Device::open(None).await?;
        device
            .bind(&format!("{}@{HOST}", name.to_lowercase()))
            .await?;
        planned.push((name, device));
    }
    // The tablet and phone use the same account and different device
    // and membership keys. Publish both in one signed directory write.
    let mut accounts = std::collections::HashMap::new();
    for (name, _) in &planned {
        if let std::collections::hash_map::Entry::Vacant(place) = accounts.entry(*name) {
            let secret = identity(server, name).await?;
            let entries = planned
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, d)| DeviceEntry {
                    device: d.id().to_string(),
                    key: d.device_key(),
                })
                .collect();
            let list =
                secret.sign_device_list(&format!("{}@{HOST}", name.to_lowercase()), 1, entries);
            let user = server.db.find_user(name).await?.unwrap();
            assert!(server.db.set_device_list(user.id, 1, &list, 0, &[]).await?);
            place.insert((secret, list));
        }
    }
    for (name, mut device) in planned {
        let (secret, list) = &accounts[name];
        device.set_secret(secret.clone()).await?;
        let mut peer = Peer::registered(
            server,
            name,
            secret.clone(),
            &group.position.group,
            device,
            list,
            None,
        )
        .await?;
        peer.open(&key).await;
        group.admit(&mut peer, &key, b"").await?;
        people.push(peer.unsubscribed(server, &key).await?);
    }
    Ok((people.try_into().unwrap_or_else(|_| unreachable!()), key))
}

async fn prepare(server: &Server) -> anyhow::Result<Prepared> {
    let FirstChange {
        mut kim,
        key,
        channel,
        verified,
        at,
        first,
    } = first_change(server).await?;
    let sam = identity(server, "Sam").await?;
    let mut sam = Peer::connect(server, "Sam", sam, &at.group, &key).await?;
    let ana = identity(server, "Ana").await?;
    let mut ana = Peer::connect(server, "Ana", ana, &at.group, &key).await?;
    let read = || Request::State { room: key.id() };
    let base = Base {
        channel: &channel,
        at: &at,
        installed: verified.active(),
        occupied: std::slice::from_ref(first.actor()),
        previous: None,
    };
    let other = [ana.slot.admission(0, Some(0))?];
    let competing = ana.device.start_group(
        &key,
        &Base {
            occupied: &other,
            ..base
        },
        &ana.slot,
    )?;
    // Ana has no account place yet. Opening the public channel cannot
    // make her its founder, even when her submission arrives first.
    ana.rejected_start(&competing).await;
    assert_eq!(server.db.room_epoch(&key.id()).await?, None);
    let status = kim.commit(&first).await?;
    assert_eq!(status.current.epoch, 1);
    ana.rejected_start(&competing).await;
    assert_eq!(server.db.room_epoch(&key.id()).await?, Some(1));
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
    let join = sam.join(&key, &base, &first, b"").await?;
    Ok(Prepared {
        kim,
        sam,
        _ana: Some(ana),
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
    check_join(prepare(&server).await?).await?;
    Ok(())
}

async fn check_join(prepared: Prepared) -> anyhow::Result<JoinedPair> {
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
    } = prepared;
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
        RoomEvent::Group {hub:None, answer} if matches!(answer.as_ref(), Event::Commit{..}))
    })
    .await;
    let RoomEvent::Group { hub: None, answer } = notification else {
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
            position: position.clone(),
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
    Ok(JoinedPair {
        kim,
        sam,
        key,
        channel,
        position,
        installed: verified,
        places: vec![first.actor().clone(), join.actor().clone()],
        last: join,
    })
}

/// Bind the same two devices in a second group and check the signed
/// invitation on the device that receives the sealed join note.
pub(super) async fn private_pair(
    server: &Server,
    previous: JoinedPair,
    key: RoomKey,
) -> anyhow::Result<JoinedPair> {
    use hermod_proto::{JoinNote, JoinTicket};
    let JoinedPair {
        mut kim,
        mut sam,
        key: contact,
        ..
    } = previous;
    let room = key.id();
    let owner = kim.person.secret.clone().unwrap();
    let peer = sam.person.secret.clone().unwrap();
    let scope = kim.device.fresh_group(&key, 1)?;
    kim.bind_again(server, &scope).await?;
    sam.bind_again(server, &scope).await?;
    let roster = NextRoster::first(&room).roster(vec![Admin {
        address: kim.person.address(),
        key: owner.identity_key(),
        level: Level::Owner,
    }]);
    send_room(
        &mut kim.person.ws,
        RoomRequest::PrivateChannelCreate {
            auth_key: key.auth_key(),
            room: room.clone(),
            roster: owner.sign_roster(&roster),
            rules: None,
            federated: false,
        },
    )
    .await;
    assert_eq!(
        answer(&mut kim.person).await,
        RoomEvent::PrivateChannel { room: room.clone() }
    );
    assert!(matches!(
        open_with(&mut kim.person, &key, None).await,
        RoomEvent::Opened { ticket: None, .. }
    ));
    let FirstChange {
        mut kim,
        key,
        channel,
        verified,
        first,
        ..
    } = draft_start(kim, key, scope).await?;
    let created = kim.commit(&first).await?;
    let at = created.current;
    let ticket = JoinTicket::random();
    let mut offer = create_ticket(&key, &ticket, None, None);
    let RoomRequest::CreateTicket { label, .. } = &mut offer else {
        unreachable!()
    };
    *label = Some("Choir practice".into());
    let offer = staff_signed(&ChannelAdmin(owner.clone()), &kim.person.address(), offer);
    send_room(&mut kim.person.ws, offer).await;
    assert!(matches!(
        answer(&mut kim.person).await,
        RoomEvent::TicketCreated { .. }
    ));
    let accept = sam.person.accept(&key, &ticket, 0, false).unwrap();
    let RoomEvent::Opened {
        ticket: Some(record),
        ..
    } = open_signed(&mut sam.person, &key, Some(accept.clone())).await
    else {
        panic!("missing signed invitation")
    };
    assert!(record.holds(&room, &owner.identity_key()));
    assert_eq!(record.by, kim.person.address());
    assert!(record.fits(&accept));
    let note = JoinNote {
        ticket: Some(record),
        accept: Some(accept),
    };
    let previous = first.head().open(&first.actor().device_key).unwrap();
    let base = Base {
        channel: &channel,
        at: &at,
        installed: verified.active(),
        occupied: std::slice::from_ref(first.actor()),
        previous: Some((first.head(), &previous)),
    };
    let Event::State { state } = kim.ask(Request::State { room: room.clone() }).await else {
        panic!("missing start")
    };
    kim.device
        .synchronize(&base, &kim.origin.origin(HOST), &state, |_, _| false)?;
    let join = sam.join(&key, &base, &first, &note.to_bytes()).await?;
    assert_ne!(join.object(Object::SealedJoin).unwrap(), note.to_bytes());
    let mut pair = check_join(Prepared {
        kim,
        sam,
        _ana: None,
        key,
        channel,
        verified,
        first,
        at,
        join,
    })
    .await?;
    let joined = pair.kim.device.take_joins();
    assert!(joined.iter().any(|j| j.room == contact.id()
        && j.member.address == pair.sam.person.address()
        && j.note.is_empty()));
    let observed = joined
        .iter()
        .find(|j| j.room == room && j.member.address == pair.sam.person.address())
        .unwrap();
    let opened = JoinNote::from_bytes(&observed.note);
    assert!(opened == note, "the private invitation must survive replay");
    let accepted = opened.accept.unwrap();
    assert!(accepted.holds(&room, &peer.identity_key()));
    assert_eq!(accepted.address, pair.sam.person.address());
    assert!(opened.ticket.unwrap().fits(&accepted));
    use hermod_e2ee::admission::{Gate, Review};
    let list = async |name: &str| {
        let id = server.db.find_user(name).await?.unwrap().id;
        anyhow::Ok(server.db.device_list(id).await?.unwrap())
    };
    let kim_list = list("Kim").await?;
    let sam_list = list("Sam").await?;
    let previous = pair
        .last
        .head()
        .open(&pair.last.actor().device_key)
        .unwrap();
    let base = Base {
        channel: &pair.channel,
        at: &pair.position,
        installed: pair.installed.active(),
        occupied: &pair.places,
        previous: Some((pair.last.head(), &previous)),
    };
    let Event::State { state } = pair.kim.ask(Request::State { room: room.clone() }).await else {
        panic!("missing joined state")
    };
    pair.kim
        .device
        .synchronize(&base, &pair.kim.origin.origin(HOST), &state, |_, _| false)?;
    assert_eq!(
        pair.kim.device.review(&base, true, |p| {
            if p.account == pair.kim.proof.binding.challenge.account
                && owner.identity_key() == p.account.identity
            {
                Review::Authorized(&kim_list)
            } else if p.account == pair.sam.proof.binding.challenge.account
                && peer.identity_key() == p.account.identity
                && p.account.address == accepted.address
            {
                Review::Authorized(&sam_list)
            } else {
                Review::Refused
            }
        })?,
        Gate::Released
    );
    Ok(pair)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_with_a_ticket_carries_what_the_members_devices_check() -> anyhow::Result<()> {
    let server = start().await;
    let contact = signed_contact(&server).await?;
    let mut pair = private_pair(&server, contact, RoomKey::random()).await?;
    // A renewal must never carry forward a prior admission.
    assert_eq!(pair.renew().await?, 3);
    assert!(pair.last.object(Object::SealedJoin).is_none());
    let Event::Snapshot { snapshot, .. } = pair
        .kim
        .ask(Request::Snapshot {
            position: pair.position.clone(),
        })
        .await
    else {
        panic!("missing renewal")
    };
    let Event::Commit { record, .. } = pair
        .kim
        .ask(Request::Replay {
            position: pair.position,
            snapshot,
            after: 2,
        })
        .await
    else {
        panic!("missing renewal replay")
    };
    assert!(record.fetch(Object::SealedJoin).is_none());
    Ok(())
}

/// Ignore duplicate state announcements but never skip a commit or receipt.
pub(super) async fn next_change(ws: &mut Ws) -> RoomEvent {
    wait_room(ws, |e| {
        !matches!(e, RoomEvent::Group {hub:None, answer}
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
        hub: None,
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
    let RoomEvent::Group { hub: None, answer } = answer else {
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
        matches!(next_change(&mut kim.ws).await,RoomEvent::Group {hub:None, answer}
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
