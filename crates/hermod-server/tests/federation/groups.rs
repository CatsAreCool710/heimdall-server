//! Signed group setup through the same host and follower sockets as the tests.
use super::*;
use hermod_e2ee::{
    Device,
    membership::Enrollment,
    round::{Base, Draft, Join, Snapshot},
};
use hermod_proto::{
    binding::{Admission, Channel, Group, Id, Proof},
    federation::ServerKey,
    keylog::{Discovery, VerifiedProposer},
    keys::{DeviceEntry, SignedDeviceList},
    objects::{Assembly, Manifest, Object},
    proposed::{Outcome, Position},
    wire::{Event, Request},
};
use hermod_server::history::now;

pub(super) struct Phone {
    device: Device,
    list: SignedDeviceList,
    slots: std::collections::HashMap<String, (Enrollment, Proof)>,
}

impl Person {
    pub(super) async fn member(server: &Server, name: &str) -> (Self, AccountSecret) {
        let [person] = Self::phones(server, name).await;
        let secret = person.secret.clone().unwrap();
        (person, secret)
    }

    pub(super) async fn phones<const N: usize>(server: &Server, name: &str) -> [Self; N] {
        let address = hermod_proto::address_key(name, server.domain);
        let secret = AccountSecret::generate();
        let mut devices = vec![];
        for _ in 0..N {
            let mut device = Device::open(None).await.unwrap();
            device.bind(&address).await.unwrap();
            device.set_secret(secret.clone()).await.unwrap();
            devices.push(device);
        }
        let entries = devices
            .iter()
            .map(|device| DeviceEntry {
                device: device.id().into(),
                key: device.device_key(),
            })
            .collect();
        let list = secret.sign_device_list(&address, 1, entries);
        let mut people = vec![];
        for device in devices {
            let mut person = Self::login(server, name, device.id()).await;
            if people.is_empty() {
                person
                    .send(ClientMessage::SetIdentity {
                        identity: secret.identity_info(),
                        device: None,
                        device_list: Some(list.clone()),
                    })
                    .await;
                person
                    .wait(|m| matches!(m, ServerMessage::Devices { .. }).then_some(()))
                    .await;
            }
            person.secret = Some(secret.clone());
            person.phone = Some(Box::new(Phone {
                device,
                list: list.clone(),
                slots: Default::default(),
            }));
            people.push(person);
        }
        people.try_into().ok().unwrap()
    }

    pub(super) fn unplug(mut self) -> (AccountSecret, Box<Phone>) {
        (self.secret.take().unwrap(), self.phone.take().unwrap())
    }

    pub(super) async fn resume(
        server: &Server,
        name: &str,
        (secret, phone): (AccountSecret, Box<Phone>),
    ) -> Self {
        let mut person = Self::login(server, name, phone.device.id()).await;
        person.phone = Some(phone);
        person.secret = Some(secret);
        person
    }

    fn home(&self) -> &str {
        hermod_proto::split_address(&self.address).1.unwrap()
    }

    fn phone(&self) -> &Phone {
        self.phone.as_deref().unwrap()
    }
    fn phone_mut(&mut self) -> &mut Phone {
        self.phone.as_deref_mut().unwrap()
    }

    async fn exchange(&mut self, host: &str, room: &str, action: Request) -> Event {
        let hub = (host != self.home()).then(|| host.to_owned());
        let session = action
            .needs_session()
            .then(|| self.phone().slots[room].1.binding.challenge.session);
        let reading = matches!(action, Request::State { .. });
        let sending = if let Request::Submit { mutation } = &action {
            Some(mutation.attempt.clone())
        } else {
            None
        };
        self.ask(RoomRequest::Group {
            hub: hub.clone(),
            session,
            action: Box::new(action),
        })
        .await;
        // Keep unrelated events for the assertions that follow the exchange.
        loop {
            if let Some(i) = self
                .room
                .iter()
                .position(|e| matches!(e, RoomEvent::Error { .. } | RoomEvent::Group { .. }))
            {
                match self.room.remove(i).unwrap() {
                    RoomEvent::Group { hub: from, answer } => match *answer {
                        Event::Nominated { .. } => continue,
                        Event::State { .. } | Event::Evidence { .. } if !reading => continue,
                        Event::Commit { record, .. }
                            if Some(&record.commit.attempt) == sending.as_ref() =>
                        {
                            continue;
                        }
                        event => {
                            assert_eq!(from, hub);
                            return event;
                        }
                    },
                    other => panic!("group request failed {other:?}"),
                }
            }
            assert!(self.pull(WAIT).await, "missing group answer from {host}");
        }
    }

    pub(super) fn only_device(&mut self, version: u64) -> SignedDeviceList {
        let device = &self.phone().device;
        let list = self.secret.as_ref().unwrap().sign_device_list(
            &self.address,
            version,
            vec![DeviceEntry {
                device: device.id().into(),
                key: device.device_key(),
            }],
        );
        self.phone_mut().list = list.clone();
        list
    }

    pub(super) async fn bind(&mut self, host: &str, scope: &Group) {
        let room = &scope.room;
        let Event::Challenge { challenge } = self
            .exchange(host, room, Request::Challenge { room: room.clone() })
            .await
        else {
            panic!("no room challenge")
        };
        assert_eq!(challenge.hub, host);
        assert_eq!(challenge.account.address, self.address);
        assert_eq!(challenge.home, self.home());
        let phone = self.phone_mut();
        // A new login proves the existing MLS leaf. Enrolling again would
        // generate a new membership key for a different admission.
        let slot = if let Some((prior, _)) = phone.slots.remove(room) {
            assert_eq!(prior.admission(0, Some(0)).unwrap().group, *scope);
            prior
        } else {
            phone.device.enroll(&challenge.account, scope).unwrap()
        };
        let proof = slot
            .proof(&phone.device, host, &challenge, &phone.list)
            .unwrap();
        let bound = self
            .exchange(
                host,
                room,
                Request::Bind {
                    proof: Box::new(proof.clone()),
                },
            )
            .await;
        assert!(
            matches!(bound,Event::Bound{session,expires} if session==challenge.session && expires==challenge.expires)
        );
        self.phone_mut().slots.insert(room.clone(), (slot, proof));
    }

    pub(super) async fn rebind(&mut self, key: &RoomKey) {
        let (slot, proof) = &self.phone().slots[&key.id()];
        let scope = slot.admission(0, Some(0)).unwrap().group;
        let host = proof.binding.challenge.hub.clone();
        self.bind(&host, &scope).await;
    }

    async fn submit(&mut self, host: &str, draft: &Draft) -> Position {
        let room = &draft.attempt().group.room;
        for part in draft.parts() {
            assert!(matches!(
                self.exchange(host, room, Request::Upload { part }).await,
                Event::Received { .. }
            ));
        }
        let phone = self.phone();
        let mutation = draft
            .authorize(&phone.device, &phone.slots[room].1)
            .unwrap();
        let Event::Status { status } = self
            .exchange(host, room, Request::Submit { mutation })
            .await
        else {
            panic!("missing receipt")
        };
        assert!(status.answers(draft.attempt(), draft.submission()));
        assert_eq!(status.outcome, Outcome::Accepted);
        assert!(self.phone_mut().device.settle(&status).unwrap());
        status.current
    }

    async fn fetch(
        &mut self,
        host: &str,
        room: &str,
        snapshot: Id,
        manifest: &Manifest,
    ) -> Vec<u8> {
        let mut assembly = Assembly::new(manifest.clone(), snapshot, now()).unwrap();
        for index in 0..manifest.count {
            let Event::Part { part } = self
                .exchange(
                    host,
                    room,
                    Request::Fetch {
                        manifest: manifest.clone(),
                        index,
                    },
                )
                .await
            else {
                panic!("missing snapshot part")
            };
            assembly.put(snapshot, part, now()).unwrap();
        }
        assembly.finish(now()).unwrap()
    }

    /// Begin a group in an already opened room.
    pub(super) async fn start(&mut self, key: &RoomKey) -> Active {
        let room = key.id();
        let host = self.home().to_owned();
        let group = self.phone().device.fresh_group(key, 1).unwrap();
        self.bind(&host, &group).await;
        let lookup = Discovery::begin(&host, None, None, now()).unwrap();
        let Event::Proposer { proof } = self
            .exchange(
                &host,
                &room,
                Request::Proposer {
                    lookup: lookup.request().clone(),
                },
            )
            .await
        else {
            panic!("missing proposer")
        };
        let origin = self.origin.clone().unwrap();
        let verified = lookup.verify(&proof, &origin.origin(&host), now()).unwrap();
        let Event::Preparation {
            generation: 1,
            revision,
            control_revision,
            channel,
            frozen: None,
            ..
        } = self
            .exchange(&host, &room, Request::State { room: room.clone() })
            .await
        else {
            panic!("missing preparation")
        };
        let channel = channel.unwrap_or_else(|| Channel {
            host: host.clone(),
            creation: Id::fresh(),
            origin_hash: hermod_proto::moderation::first_link(&room),
        });
        let phone = self.phone_mut();
        let (slot, _) = &phone.slots[&room];
        let initial = Position {
            group,
            epoch: 0,
            revision,
            control_revision,
        };
        let places = vec![slot.admission(0, Some(0)).unwrap()];
        let base = Base {
            at: &initial,
            installed: verified.active(),
            previous: None,
            occupied: &places,
            channel: &channel,
        };
        let last = phone.device.start_group(key, &base, slot).unwrap();
        let position = self.submit(&host, &last).await;
        assert_eq!(position.epoch, 1);
        Active {
            position,
            channel,
            origin,
            last,
            places,
            verified,
        }
    }
}

pub(super) struct Active {
    pub position: Position,
    channel: Channel,
    origin: ServerKey,
    last: Draft,
    places: Vec<Admission>,
    verified: VerifiedProposer,
}

impl Active {
    pub(super) async fn admit(&mut self, person: &mut Person, key: &RoomKey) {
        person.bind(&self.channel.host, &self.position.group).await;
        self.join(person, key).await;
    }

    pub(super) async fn witness(&mut self, first: &mut Person, person: &mut Person, key: &RoomKey) {
        person.bind(&self.channel.host, &self.position.group).await;
        self.join_at(person, key, Some(first), b"").await;
    }
    pub(super) async fn join(&mut self, person: &mut Person, key: &RoomKey) {
        self.join_at(person, key, None, b"").await;
    }
    pub(super) async fn join_with_note(&mut self, person: &mut Person, key: &RoomKey, note: &[u8]) {
        self.join_at(person, key, None, note).await;
    }
    async fn join_at(
        &mut self,
        person: &mut Person,
        key: &RoomKey,
        witness: Option<&mut Person>,
        note: &[u8],
    ) {
        let room = &key.id();
        let host = &self.channel.host;
        let Event::State { state } = person
            .exchange(host, room, Request::State { room: room.clone() })
            .await
        else {
            panic!("missing join state")
        };
        let current = state.open(&self.origin.key).unwrap();
        assert!(!current.held && current.matches_roster(&self.places));
        assert_eq!(current.position.group, self.position.group);
        assert_eq!(current.position.epoch, self.position.epoch);
        let Event::Snapshot {
            position,
            snapshot,
            tree,
            sealed_info,
            head,
            signer_leaf,
        } = person
            .exchange(
                host,
                room,
                Request::Snapshot {
                    position: current.position.clone(),
                },
            )
            .await
        else {
            panic!("missing tree")
        };
        assert_eq!(position, current.position);
        assert_eq!(head, *self.last.head());
        assert_eq!(signer_leaf, self.last.actor().leaf);
        let tree = person.fetch(host, room, snapshot, &tree).await;
        let info = person.fetch(host, room, snapshot, &sealed_info).await;
        assert_eq!(info, self.last.object(Object::SealedInfo).unwrap());
        let previous = head.open(&self.last.actor().device_key).unwrap();
        let base = Base {
            at: &position,
            installed: self.verified.active(),
            previous: Some((&head, &previous)),
            occupied: &self.places,
            channel: &self.channel,
        };
        let phone = person.phone_mut();
        let draft = phone
            .device
            .join_group(
                key,
                &base,
                &phone.slots[room].0,
                Join {
                    snapshot: Snapshot {
                        tree: &tree,
                        info: &info,
                    },
                    note,
                    origin: &self.origin.origin(host),
                    state: &state,
                },
            )
            .unwrap();
        let accepted = person.submit(host, &draft).await;
        assert_eq!(accepted.epoch, position.epoch + 1);
        if let Some(member) = witness {
            let incoming = hermod_e2ee::replay::Delivery {
                attempt: draft.attempt(),
                actor: draft.actor(),
                head: draft.head(),
                wire: draft.object(Object::Commit).unwrap(),
                sealed_join: draft.object(Object::SealedJoin),
                proposals: &[],
                replacement: None,
            };
            assert_eq!(
                member
                    .phone_mut()
                    .device
                    .receive_change(key, &base, &incoming, |_, _| unreachable!())
                    .unwrap(),
                hermod_e2ee::Applied::Merged
            );
        }
        self.position = accepted;
        self.places.push(draft.actor().clone());
        self.last = draft;
    }
}

impl Person {
    pub(super) fn handoff(&mut self, key: &RoomKey) -> hermod_proto::handoff::SignedHandoffKey {
        self.phone_mut().device.make_handoff_key(&key.id()).unwrap()
    }

    pub(super) async fn open_bare(
        &mut self,
        key: &RoomKey,
        hub: Option<&str>,
    ) -> (u32, Vec<u32>, u64) {
        let secret = self.secret.take();
        let opened = self.open(key, hub).await;
        self.secret = secret;
        opened
    }
}

/// Both consents reach the host before the recipient opens. The first
/// device checks the returned join manifest against the signed change.
pub(super) async fn pair(
    first: &mut Person,
    second: &mut Person,
    key: &RoomKey,
) -> (u32, u32, Active) {
    let (a, b, group, _) = pair_with_departure(first, second, key, None).await;
    (a, b, group)
}

pub(super) async fn pair_with_departure(
    first: &mut Person,
    second: &mut Person,
    key: &RoomKey,
    departing: Option<u32>,
) -> (
    u32,
    u32,
    Active,
    hermod_proto::record::Signed<hermod_proto::contact::Pair>,
) {
    use hermod_proto::contact::Pair;
    let (a, _, _) = first.open_bare(key, None).await;
    let mut group = first.start(key).await;
    let host = first.home().to_string();
    let room = key.id();
    let other = second.home().to_string();
    let Event::ContactIdentity { account } = first
        .exchange(
            &other,
            &room,
            Request::ContactIdentity {
                address: second.address.clone(),
            },
        )
        .await
    else {
        panic!("missing contact identity")
    };
    second.bind(&host, &group.position.group).await;
    assert_eq!(
        account,
        second.phone().slots[&room].1.binding.challenge.account
    );
    let pair = Pair {
        channel: group.channel.clone(),
        room: room.clone(),
        generation: 1,
        inviter: first.phone().slots[&room]
            .1
            .binding
            .challenge
            .account
            .clone(),
        recipient: account,
    };
    let invitation = first.secret.as_ref().unwrap().offer_contact(&pair).unwrap();
    let agreement = second
        .secret
        .as_ref()
        .unwrap()
        .accept_contact(&pair, &invitation)
        .unwrap();
    let Event::ContactConfirmed { confirmed } = second
        .exchange(
            &host,
            &room,
            Request::ConfirmContact {
                agreement: Box::new(agreement.clone()),
            },
        )
        .await
    else {
        panic!("missing host confirmation")
    };
    assert_eq!(confirmed.agreement, agreement);
    assert!(confirmed.verified(&pair, &group.origin.origin(&host), now()));
    assert!(
        matches!(first.exchange(&host,&room,Request::ContactStatus{invitation:invitation.digest()}).await,Event::ContactConfirmed{confirmed:other} if confirmed==other)
    );
    let (b, others, last) = second
        .open_bare(key, (host != other).then_some(host.as_str()))
        .await;
    assert_eq!((others, last), (vec![a], 0));
    if let Some(sub) = departing {
        assert_eq!(
            first.event().await,
            RoomEvent::Left {
                room: room.clone(),
                sub
            }
        );
    }
    assert_eq!(
        first.event().await,
        RoomEvent::Joined {
            room: room.clone(),
            sub: b
        }
    );
    let current = first
        .exchange(&host, &room, Request::State { room: room.clone() })
        .await;
    assert!(
        matches!(current,Event::State{state} if state.open(&group.origin.key).is_some_and(|s|s.position==group.position))
    );
    group.join_at(second, key, Some(first), b"").await;
    let (record, signed) = first
        .find(|event| match event {
            RoomEvent::Group { hub: None, answer } => match *answer {
                Event::Commit { record, head } => Some((record, head)),
                Event::State { state }
                    if state.open(&group.origin.key).unwrap().position.epoch == 1 =>
                {
                    None
                }
                _ => panic!("unexpected change before join"),
            },
            _ => None,
        })
        .await;
    let join = &group.last;
    assert_eq!(signed, *join.head());
    assert_eq!(&record.commit.attempt, join.attempt());
    let wire = join.object(Object::Commit).unwrap();
    assert!(
        record
            .commit
            .objects
            .iter()
            .any(|m| m.object == Object::Commit && m.matches(wire))
    );
    let RoomEvent::Group { hub: None, answer } = first.event().await else {
        panic!("missing state after join")
    };
    assert!(
        matches!(*answer,Event::State{state} if state.open(&group.origin.key).is_some_and(|s|s.position==group.position && s.matches_roster(&group.places)))
    );
    (a, b, group, invitation)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_remote_peer_checks_the_inviter_ending_after_login() {
    use hermod_proto::{
        contact::ExpectedEnd, control::settlement::ChannelNotice, wire::AccountResult,
    };
    let both = servers(&[ORG, NET], |_, _| {}).await;
    let (org, net) = (&both[0], &both[1]);
    let (mut kim, secret) = Person::member(org, "Kim").await;
    let (mut sam, _) = Person::member(net, "Sam").await;
    let key = RoomKey::random();
    let (_, _, group, invitation) = pair_with_departure(&mut kim, &mut sam, &key, None).await;
    let pair = invitation.open(&secret.identity_key()).unwrap();
    let offline = sam.unplug();
    drop(kim);
    let id = org.db.find_user("Kim").await.unwrap().unwrap().id;
    org.db.begin_settlement(id, ORG).await.unwrap();
    org.db.erase_settled(id, &org.config).await.unwrap();
    assert!(org.db.room_epoch(&key.id()).await.unwrap().is_none());
    let mut sam = Person::resume(net, "Sam", offline).await;
    let notice = sam
        .wait(|event| match event {
            ServerMessage::AccountControl { answer } => match *answer {
                AccountResult::Change { notice } => Some(notice),
                _ => None,
            },
            _ => None,
        })
        .await;
    assert_eq!(notice.channel, pair.channel);
    assert_eq!(notice.revision, pair.generation);
    let ChannelNotice::ContactEnded { proof } = notice.change else {
        panic!("Expected the contact ending");
    };
    let origin = group.origin.origin(ORG);
    assert!(proof.verified(
        &ExpectedEnd {
            pair: &pair,
            invitation: &invitation,
            recipient: &pair.recipient,
            hub: &origin,
            home: &origin,
            notice: notice.id,
        },
        now()
    ));
}

impl Active {
    pub(super) async fn review(&self, member: &mut Person, peer: &Person, key: &RoomKey) {
        use hermod_e2ee::admission::{Gate, Review};
        let room = key.id();
        let Event::State { state } = member
            .exchange(
                &self.channel.host,
                &room,
                Request::State { room: room.clone() },
            )
            .await
        else {
            panic!("no state for admission")
        };
        let head = self
            .last
            .head()
            .open(&self.last.actor().device_key)
            .unwrap();
        let base = Base {
            at: &self.position,
            previous: Some((self.last.head(), &head)),
            channel: &self.channel,
            installed: self.verified.active(),
            occupied: &self.places,
        };
        let own = member.address.clone();
        let phone = member.phone_mut();
        phone
            .device
            .synchronize(
                &base,
                &self.origin.origin(&self.channel.host),
                &state,
                |_, _| false,
            )
            .unwrap();
        let gate = phone
            .device
            .review(&base, true, |p| {
                if p.account.address == own {
                    Review::Authorized(&phone.list)
                } else {
                    assert_eq!(p.account.address, peer.address);
                    Review::Authorized(&peer.phone().list)
                }
            })
            .unwrap();
        assert_eq!(gate, Gate::Released);
    }

    pub(super) async fn case_route(
        &self,
        person: &mut Person,
    ) -> hermod_proto::control::settlement::CaseRoute {
        use hermod_proto::{
            binding::{Attempt, Operation},
            wire::Change,
        };
        let at = &self.position;
        let room = &at.group.room;
        let case = Id::fresh();
        let attempt = Attempt {
            group: at.group.clone(),
            base: at.epoch,
            revision: at.revision,
            control_revision: at.control_revision,
            operation: Operation::Control,
            attempt: case,
        };
        let body = serde_json::to_vec(&Change::CaseRoute {
            channel: self.channel.clone(),
            case,
        })
        .unwrap();
        let phone = person.phone();
        let m = phone
            .device
            .authorize_change(&phone.slots[room].1, attempt, body)
            .unwrap();
        let expected = m.digest();
        let mut saved = None;
        for _ in 0..2 {
            let answer = person
                .exchange(
                    &self.channel.host,
                    room,
                    Request::Submit {
                        mutation: m.clone(),
                    },
                )
                .await;
            let Event::CaseRoute { request, route } = answer else {
                panic!("missing case reference")
            };
            assert_eq!(request, expected);
            assert_eq!(route.case, case);
            if let Some(old) = saved {
                assert_eq!(old, route)
            }
            saved = Some(route);
        }
        saved.unwrap()
    }

    pub(super) async fn depart(&self, person: &mut Person) {
        let place = self
            .places
            .iter()
            .find(|p| p.account.address == person.address)
            .unwrap();
        let departure = person.phone_mut().device.queue_departure(place).unwrap();
        let request = departure.digest();
        let queued = person.phone_mut().device.departures().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].host, self.channel.host);
        assert_eq!(queued[0].signed, departure);
        let answer = person
            .exchange(
                &queued[0].host,
                &place.group.room,
                Request::Leave {
                    place: Box::new(place.clone()),
                    departure,
                },
            )
            .await;
        assert!(matches!(answer,Event::Received{request:r} if r==request));
        assert!(
            person
                .phone_mut()
                .device
                .departure_delivered(&self.channel.host, request)
                .unwrap()
        );
    }

    pub(super) async fn carry_delisting(
        &mut self,
        member: &mut Person,
        key: &RoomKey,
        address: &str,
        list: &SignedDeviceList,
    ) {
        self.carry_account_change(member, key, address, |place, source| {
            source.covers_delisting(place, list)
        })
        .await;
    }

    pub(super) async fn carry_account_change(
        &mut self,
        member: &mut Person,
        key: &RoomKey,
        address: &str,
        valid: impl Fn(&Admission, &hermod_proto::proposed::Cause) -> bool,
    ) {
        let signed = member
            .find(|event| match event {
                RoomEvent::Group { hub: None, answer } => match *answer {
                    Event::State { state }
                        if state.open(&self.origin.key).is_some_and(|s| s.held) =>
                    {
                        Some(state)
                    }
                    _ => None,
                },
                RoomEvent::Due { .. } => panic!("unexpected room task for an account change"),
                _ => None,
            })
            .await;
        let state = signed.open(&self.origin.key).unwrap();
        assert_eq!(state.position.group, self.position.group);
        assert_eq!(state.position.epoch, self.position.epoch);
        assert!(state.position.revision > self.position.revision);
        assert_eq!(state.proposals.len(), 1);
        let target = &state.proposals[0].target;
        assert_eq!(target.place.account.address, address);
        assert_eq!(
            self.places.iter().find(|p| p.account.address == address),
            Some(&target.place)
        );
        assert_eq!(state.available.len(), 1);
        assert_eq!(target.cause, state.available[0].id);
        assert!(valid(&target.place, &state.available[0].source));
        let nomination = member
            .find(|event| match event {
                RoomEvent::Group { hub: None, answer } => match *answer {
                    Event::Nominated { nomination } => Some(nomination),
                    _ => None,
                },
                _ => None,
            })
            .await;
        assert_eq!(nomination.batch, state.batch);
        assert_eq!(nomination.position, state.position);
        assert_eq!(
            nomination.session,
            member.phone().slots[&self.position.group.room]
                .1
                .binding
                .challenge
                .session
        );
        let previous = self
            .last
            .head()
            .open(&self.last.actor().device_key)
            .unwrap();
        let base = Base {
            at: &state.position,
            previous: Some((self.last.head(), &previous)),
            installed: self.verified.active(),
            occupied: &self.places,
            channel: &self.channel,
        };
        let device = &mut member.phone_mut().device;
        device
            .synchronize(
                &base,
                &self.origin.origin(&self.channel.host),
                &signed,
                |_, _| false,
            )
            .unwrap();
        let key_room = &self.position.group.room;
        assert_eq!(key.id(), *key_room);
        let removal = device
            .carry_batch(key, &base, &self.places[0], true, |p, e| {
                p == &target.place && valid(p, &e.source)
            })
            .unwrap();
        let at = member.submit(&self.channel.host, &removal).await;
        assert_eq!(at.epoch, self.position.epoch + 1);
        self.places.retain(|p| p != &target.place);
        self.position = at;
        self.last = removal;
    }

    /// A kick revokes access at once. The old epoch stays blocked until
    /// a member commits the matching externally signed Remove.
    pub(super) async fn carry_kick(
        &mut self,
        member: &mut Person,
        key: &RoomKey,
        roster: &hermod_proto::moderation::SignedRoster,
        address: &str,
    ) {
        use hermod_proto::{objects::Transfer, proposed::Announcement};
        let room = key.id();
        let host = &self.channel.host;
        let Event::Evidence { manifest } = member
            .exchange(host, &room, Request::State { room: room.clone() })
            .await
        else {
            panic!("missing signed kick")
        };
        let Transfer::Fetch { snapshot } = manifest.transfer else {
            panic!("wrong transfer")
        };
        let ann: Announcement =
            serde_json::from_slice(&member.fetch(host, &room, snapshot, &manifest).await).unwrap();
        assert_eq!(ann.rosters, std::slice::from_ref(roster));
        let origin = self.origin.origin(host);
        let state = ann.state.open(&self.origin.key).unwrap();
        assert_eq!(state.position.group, self.position.group);
        assert_eq!(state.position.epoch, self.position.epoch);
        assert!(state.held);
        assert_eq!(state.proposals.len(), 1);
        let previous = self
            .last
            .head()
            .open(&self.last.actor().device_key)
            .unwrap();
        let base = Base {
            at: &state.position,
            previous: Some((self.last.head(), &previous)),
            installed: self.verified.active(),
            occupied: &self.places,
            channel: &self.channel,
        };
        let device = &mut member.phone_mut().device;
        device
            .synchronize(&base, &origin, &ann.state, |_, _| false)
            .unwrap();
        let removal = device
            .carry_batch(key, &base, &self.places[0], true, |place, e| {
                place.account.address == address
                    && e.source.covers_kick(place, &state.position, None)
                    && e.source.authority().is_some_and(|a| {
                        a.channel == self.channel
                            && a.revision == state.position.control_revision
                            && e.source.authorized_action(a, roster, &room, address)
                    })
            })
            .unwrap();
        let at = member.submit(host, &removal).await;
        assert_eq!(at.epoch, self.position.epoch + 1);
        self.places.retain(|p| p.account.address != address);
        self.position = at;
        self.last = removal;
    }
}
