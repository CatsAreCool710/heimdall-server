//! A real follower's logged-in devices, driven over the raw link so
//! the voice tests can send malformed and reordered frames.
use super::*;
mod restart;
use crate::keylog::KeyLog;
use hermod_e2ee::{
    Device,
    membership::Enrollment,
    round::{Base, Draft, Join, Snapshot},
};
use hermod_proto::{
    Reach,
    binding::{Group, Id, Proof, RemoteLogin},
    objects::Object,
    proposed::{Outcome, Position},
    wire::{Event, Request},
};

struct Phone {
    conn: u64,
    login: RemoteLogin,
    device: Device,
    list: hermod_proto::SignedDeviceList,
    slot: Enrollment,
}

async fn exchange(link: &mut Link, conn: u64, session: Option<Id>, action: Request) -> Event {
    say(
        link,
        &LinkFrame::Request {
            conn,
            request: RoomRequest::Group {
                hub: Some(ORG.into()),
                session,
                action: Box::new(action),
            },
        },
    )
    .await;
    hears(link, |frame| match frame {
        LinkFrame::Events {
            to,
            event: RoomEvent::Group { hub: None, answer },
        } if to == [conn] => match *answer {
            Event::Nominated { .. } | Event::Commit { .. } => None,
            answer => Some(answer),
        },
        LinkFrame::Events {
            to,
            event: RoomEvent::Error { message, .. },
        } if to == [conn] => panic!("group request from connection {conn} refused: {message}"),
        _ => None,
    })
    .await
}

impl Phone {
    async fn new(
        db: &Db,
        log: &KeyLog,
        group: &Group,
        conn: u64,
        name: &str,
    ) -> anyhow::Result<Self> {
        Self::registered(db, log, group, conn, name, NET).await
    }

    async fn registered(
        db: &Db,
        log: &KeyLog,
        group: &Group,
        conn: u64,
        name: &str,
        home: &str,
    ) -> anyhow::Result<Self> {
        let address = hermod_proto::address_key(name, home);
        let user = db.create_user(name, "test password").await?.id;
        let secret = AccountSecret::generate();
        let mut device = Device::open(None).await?;
        device.bind(&address).await?;
        device.set_secret(secret.clone()).await?;
        let list = secret.sign_device_list(
            &address,
            1,
            vec![DeviceEntry {
                device: device.id().into(),
                key: device.device_key(),
            }],
        );
        assert!(
            log.publish_identity(user, name, &secret.identity_info(), None, Some((1, &list)))
                .await?
        );
        let account = db.local_principal(&address, home).await?.unwrap();
        let slot = device.enroll(&account, group)?;
        let login = RemoteLogin {
            account,
            device: device.id().into(),
        };
        Ok(Self {
            conn,
            login,
            device,
            list,
            slot,
        })
    }

    async fn introduce(&self, link: &mut Link, conn: u64) {
        let address = &self.login.account.address;
        let nonce = vec![7; 32];
        say(
            link,
            &LinkFrame::Conn {
                login: Some(Box::new(self.login.clone())),
                conn,
                account: address.clone(),
                challenge: nonce.clone(),
                hidden: false,
            },
        )
        .await;
    }

    async fn answer(&self, link: &mut Link, key: &RoomKey) -> anyhow::Result<Proof> {
        let conn = self.conn;
        let Event::Challenge { challenge } =
            exchange(link, conn, None, Request::Challenge { room: key.id() }).await
        else {
            panic!("missing challenge")
        };
        assert_eq!(challenge.account, self.login.account);
        assert_eq!(challenge.home, NET);
        let proof = self.slot.proof(&self.device, ORG, &challenge, &self.list)?;
        Ok(proof)
    }

    async fn open(&self, link: &mut Link, key: &RoomKey) -> anyhow::Result<Proof> {
        let conn = self.conn;
        let address = &self.login.account.address;
        let nonce = vec![7; 32];
        self.introduce(link, conn).await;
        let proof = self.answer(link, key).await?;
        let challenge = &proof.binding.challenge;
        let bound = exchange(
            link,
            conn,
            None,
            Request::Bind {
                proof: Box::new(proof.clone()),
            },
        )
        .await;
        assert!(matches!(bound,Event::Bound{session,..} if session==challenge.session));
        let at = clock();
        let request = RoomRequest::Open {
            room: key.id(),
            hub: Some(ORG.into()),
            at: Some(at),
            auth_key: key.auth_key(),
            proof: key.prove_remote(&nonce, ORG, address, at),
            watch: None,
            accept: None,
            keep: None,
        };
        say(link, &LinkFrame::Request { conn, request }).await;
        hears(link, |frame| match frame {
            LinkFrame::Events {
                to,
                event: RoomEvent::Opened { room, .. },
            } if to == [conn] && room == key.id() => Some(()),
            LinkFrame::Events {
                to,
                event: RoomEvent::Error { message, .. },
            } if to == [conn] => panic!("remote open refused: {message}"),
            _ => None,
        })
        .await;
        Ok(proof)
    }

    async fn submit(
        &mut self,
        link: &mut Link,
        proof: &Proof,
        draft: &Draft,
    ) -> anyhow::Result<Position> {
        let session = Some(proof.binding.challenge.session);
        for part in draft.parts() {
            assert!(matches!(
                exchange(link, self.conn, session, Request::Upload { part }).await,
                Event::Received { .. }
            ));
        }
        let mutation = draft.authorize(&self.device, proof).unwrap();
        let answer = exchange(link, self.conn, session, Request::Submit { mutation }).await;
        let Event::Status { status } = answer else {
            panic!("missing submission receipt")
        };
        assert_eq!(status.outcome, Outcome::Accepted);
        assert!(self.device.settle(&status)?);
        Ok(status.current)
    }
}

pub(super) struct Speaking {
    pub(super) _org: Server,
    pub(super) _net: Server,
    pub room: String,
    pub link: Link,
    pub voice: super::super::voice::Dialed,
}

async fn published_tree(
    link: &mut Link,
    conn: u64,
    proof: &Proof,
    at: &Position,
    start: &Draft,
) -> anyhow::Result<Vec<u8>> {
    let session = Some(proof.binding.challenge.session);
    let Event::Snapshot {
        position,
        tree,
        snapshot,
        sealed_info,
        head,
        ..
    } = exchange(
        link,
        conn,
        session,
        Request::Snapshot {
            position: at.clone(),
        },
    )
    .await
    else {
        panic!("missing snapshot")
    };
    assert_eq!(&position, at);
    assert_eq!(&head, start.head());
    let tree = *tree;
    let mut assembly =
        hermod_proto::objects::Assembly::new(tree.clone(), snapshot, crate::history::now())?;
    for index in 0..tree.count {
        let Event::Part { part } = exchange(
            link,
            conn,
            session,
            Request::Fetch {
                manifest: tree.clone(),
                index,
            },
        )
        .await
        else {
            panic!("missing tree part")
        };
        assembly.put(snapshot, part, crate::history::now())?;
    }
    let tree = assembly.finish(crate::history::now())?;
    assert!(sealed_info.matches(start.object(Object::SealedInfo).unwrap()));
    Ok(tree)
}

pub(super) async fn connected() -> anyhow::Result<Speaking> {
    let (here, there) = (place().await, place().await);
    let mut host = config(ORG, &here.base, &[(NET, &there.base)]);
    let mut home = config(NET, &there.base, &[(ORG, &here.base)]);
    host.federation.limits.new_peer_percent = 100;
    home.federation.limits.new_peer_percent = 100;
    let reach = Reach::Federated;
    let key = RoomKey::for_channel("Den", ORG, reach);
    let room = key.id();
    let group = Device::open(None).await?.fresh_group(&key, 1)?;
    let db = Db::open_in_memory().await?;
    let log = KeyLog::open(&db, &Arc::new(home.clone())).await?;
    let mut sam = Phone::new(&db, &log, &group, 1, "Sam").await?;
    let mut ana = Phone::new(&db, &log, &group, 2, "Ana").await?;
    let net = serve_db(NET, there, home, db).await;
    let org = serve(ORG, here, host).await;
    let host_log = KeyLog::open(&org.db, &Arc::new(org.config.clone())).await?;
    let proposer = host_log.current_proposer().await?;
    // Both speakers are visitors on a follower. The local Owner
    // creates the group and each remote device self-joins it.
    use hermod_proto::moderation::{Admin, ChannelState, Level, NextRoster};
    let mut owner = Phone::registered(&org.db, &host_log, &group, 3, "Kim", ORG).await?;
    let actor = org.db.find_user("Kim").await?.unwrap().id;
    assert!(org.db.set_admin("Kim", true).await?);
    let secret = owner.device.secret().unwrap();
    let roster = NextRoster::first(&room).roster(vec![Admin {
        address: owner.login.account.address.clone(),
        key: secret.identity_key(),
        level: Level::Owner,
    }]);
    let staff = ChannelState::start(&room, secret.sign_roster(&roster)).unwrap();
    assert!(
        org.db
            .create_channel("Den", ORG, &staff, actor, reach)
            .await?
            .unwrap()
            .is_some()
    );
    let mut link = link(&net, ORG).await;
    let voice = voice_link(&net, ORG).await;
    let first = sam.open(&mut link, &key).await?;
    let prepare = exchange(
        &mut link,
        1,
        Some(first.binding.challenge.session),
        Request::State { room: room.clone() },
    )
    .await;
    let Event::Preparation {
        channel: Some(channel),
        revision,
        control_revision,
        ..
    } = prepare
    else {
        panic!("missing preparation")
    };
    let initial = Position {
        group,
        revision,
        control_revision,
        epoch: 0,
    };
    let base = Base {
        at: &initial,
        previous: None,
        occupied: &[owner.slot.admission(0, Some(0))?],
        channel: &channel,
        installed: Some(&proposer),
    };
    let (bound, proof) = restart::session(&owner, &key, ORG, &owner.slot)?;
    let start = owner.device.start_group(&key, &base, &owner.slot)?;
    for part in start.parts() {
        assert!(matches!(
            org.db.stage_part(actor, &bound, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let mutation = start.authorize(&owner.device, &proof).unwrap();
    let Some(Event::Status { status }) =
        Box::pin(
            org.db
                .group_submit(actor, &bound, &mutation, &key.auth_key(), &proposer),
        )
        .await?
    else {
        panic!("missing creation receipt")
    };
    assert_eq!(status.outcome, Outcome::Accepted);
    assert!(owner.device.settle(&status)?);
    let keys = keys::published(&org.db, crate::history::now()).await?;
    let Event::State { state } = exchange(
        &mut link,
        1,
        Some(first.binding.challenge.session),
        Request::State { room: room.clone() },
    )
    .await
    else {
        panic!("missing first admission state")
    };
    let prior = start.head().open(&start.actor().device_key).unwrap();
    let tree = published_tree(&mut link, 1, &first, &status.current, &start).await?;
    let admitted = sam.device.join_group(
        &key,
        &Base {
            at: &status.current,
            previous: Some((start.head(), &prior)),
            occupied: std::slice::from_ref(start.actor()),
            ..base
        },
        &sam.slot,
        Join {
            snapshot: Snapshot {
                tree: &tree,
                info: start.object(Object::SealedInfo).unwrap(),
            },
            note: b"",
            origin: &keys[0].origin(ORG),
            state: &state,
        },
    )?;
    let at = sam.submit(&mut link, &first, &admitted).await?;
    assert_eq!(at.epoch, 2);
    // An outstanding invitation also has no confirmation to forward.
    say(
        &mut link,
        &LinkFrame::Request {
            conn: 1,
            request: RoomRequest::Group {
                hub: Some(ORG.into()),
                session: Some(first.binding.challenge.session),
                action: Box::new(Request::ContactStatus {
                    invitation: admitted.head().digest(),
                }),
            },
        },
    )
    .await;
    // Polling an empty queue must not produce a spurious access
    // failure. The next reply on this connection must be the state
    // we ask for, even when the two requests arrive back to back.
    say(
        &mut link,
        &LinkFrame::Request {
            conn: 1,
            request: RoomRequest::Group {
                hub: Some(ORG.into()),
                session: Some(first.binding.challenge.session),
                action: Box::new(Request::NextRestartKey {
                    position: at.clone(),
                    after: None,
                }),
            },
        },
    )
    .await;
    assert!(matches!(
        exchange(
            &mut link,
            1,
            Some(first.binding.challenge.session),
            Request::State { room: room.clone() },
        )
        .await,
        Event::State { .. }
    ));
    let places = [start.actor().clone(), admitted.actor().clone()];
    let start = admitted;
    let prior = start.head().open(&start.actor().device_key).unwrap();
    let base = Base {
        at: &at,
        previous: Some((start.head(), &prior)),
        occupied: &places,
        ..base
    };
    let second = ana.open(&mut link, &key).await?;
    let Event::State { state } = exchange(
        &mut link,
        2,
        Some(second.binding.challenge.session),
        Request::State { room: room.clone() },
    )
    .await
    else {
        panic!("missing signed room state")
    };
    let tree = published_tree(&mut link, 2, &second, &at, &start).await?;
    let join = ana.device.join_group(
        &key,
        &base,
        &ana.slot,
        Join {
            snapshot: Snapshot {
                tree: &tree,
                info: start.object(Object::SealedInfo).unwrap(),
            },
            note: b"",
            origin: &keys[0].origin(ORG),
            state: &state,
        },
    )?;
    let current = ana.submit(&mut link, &second, &join).await?;
    assert_eq!(current.epoch, at.epoch + 1);
    assert!(!net.db.observes(&room).await?);
    Ok(Speaking {
        _org: org,
        _net: net,
        room,
        link,
        voice,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_answer_is_single_use_on_the_connection_that_asked() -> anyhow::Result<()> {
    let (here, there) = (place().await, place().await);
    let host = config(ORG, &here.base, &[(NET, &there.base)]);
    let home = config(NET, &there.base, &[(ORG, &here.base)]);
    let key = RoomKey::random();
    let group = Device::open(None).await?.fresh_group(&key, 1)?;
    let db = Db::open_in_memory().await?;
    let log = KeyLog::open(&db, &Arc::new(home.clone())).await?;
    let sam = Phone::new(&db, &log, &group, 1, "Sam").await?;
    let net = serve_db(NET, there, home, db).await;
    let _org = serve(ORG, here, host).await;
    let mut link = link(&net, ORG).await;
    sam.introduce(&mut link, 1).await;
    sam.introduce(&mut link, 2).await;
    let request = |conn, session, proof: Proof| LinkFrame::Request {
        conn,
        request: RoomRequest::Group {
            hub: Some(ORG.into()),
            session,
            action: Box::new(Request::Bind {
                proof: Box::new(proof),
            }),
        },
    };
    let refused = "That request needs a current device, channel and account.";
    let proof = sam.answer(&mut link, &key).await?;
    say(&mut link, &request(2, None, proof.clone())).await;
    let denial = event(&mut link, 2).await;
    assert!(matches!(&denial,RoomEvent::Error{room:None,request:Some(what),..} if what=="group"));
    assert_eq!(error(denial), refused);
    let correct = request(1, None, proof.clone());
    say(&mut link, &correct).await;
    assert!(
        matches!(event(&mut link,1).await,RoomEvent::Group{hub:None,answer}
        if matches!(*answer,Event::Bound{session,..} if session==proof.binding.challenge.session))
    );
    say(&mut link, &correct).await;
    assert_eq!(error(event(&mut link, 1).await), refused);
    // A malformed selector consumes the answer even when every signature is valid.
    let renewal = sam.answer(&mut link, &key).await?;
    say(&mut link, &request(1, Some(Id::fresh()), renewal.clone())).await;
    assert_eq!(error(event(&mut link, 1).await), refused);
    say(&mut link, &request(1, None, renewal)).await;
    assert_eq!(error(event(&mut link, 1).await), refused);
    // Reusing a connection number drops the former pending challenge.
    let old = sam.answer(&mut link, &key).await?;
    sam.introduce(&mut link, 1).await;
    say(&mut link, &request(1, None, old)).await;
    assert_eq!(error(event(&mut link, 1).await), refused);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn adoption_uses_the_followed_home_and_cannot_reassign_a_closed_leaf() -> anyhow::Result<()> {
    use crate::{AppState, history::now, rooms::binding::resolve_prior};
    use hermod_proto::binding::{CutoverMember, Pending};
    // Publish through the home log before serving. The running server
    // holds an in-memory index of the entries it opened.
    let (here, there) = (place().await, place().await);
    let mut host_config = config(ORG, &here.base, &[(NET, &there.base)]);
    let mut home_config = config(NET, &there.base, &[(ORG, &here.base)]);
    host_config.federation.limits.new_peer_percent = 100;
    home_config.federation.limits.new_peer_percent = 100;
    let db = Db::open_in_memory().await?;
    let log = KeyLog::open(&db, &Arc::new(home_config.clone())).await?;
    let room = RoomKey::random();
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let kim = Phone::new(&db, &log, &group, 2, "kim").await?;
    drop(log);
    let net = serve_db(NET, there, home_config, db).await;
    let org = serve(ORG, here, host_config).await;
    let state = AppState::open(Arc::new(org.config.clone()), org.db.clone(), false).await?;
    let home = &net.db;
    let who = &kim.login.account;
    let pending = Pending::issue(
        ORG.into(),
        NET.into(),
        who.clone(),
        room.id(),
        Id::fresh(),
        now(),
    )
    .unwrap();
    let binding = kim
        .slot
        .proof(&kim.device, ORG, pending.challenge(), &kim.list)?
        .binding;
    let q = CutoverMember {
        room: room.id(),
        membership: binding.membership,
        membership_key: binding.membership_key,
    };
    org.db.frozen_at_upgrade(&room.id()).await?;
    org.db.follow_room(&room.id(), NET, now()).await?;
    home.opened_hub_room(&room.id(), ORG, now()).await?;
    assert!(Box::pin(resolve_prior(&state, &q, None)).await?.is_none());
    home.followed_at_upgrade(&room.id(), ORG, who).await?;
    home.sweep().await?;
    assert!(home.prior_member(NET, "example.com", &q).await?.is_none());
    let mut forged = q.clone();
    forged.membership_key[0] ^= 1;
    assert!(
        Box::pin(resolve_prior(&state, &forged, None))
            .await?
            .is_none()
    );
    assert_eq!(
        home.prior_member(NET, ORG, &q).await?.unwrap().account,
        *who
    );
    let resolved = Box::pin(resolve_prior(&state, &q, None)).await?;
    assert_eq!(resolved.as_ref(), Some(who));
    assert!(org.db.resolved_at_upgrade(&room.id(), ORG, who).await?);
    let alternate = RoomKey::random().id();
    assert!(!org.db.resolved_at_upgrade(&alternate, ORG, who).await?);
    let user = home.find_user("kim").await?.unwrap().id;
    home.operator_closure(user, &net.config).await?;
    let id = home.create_user("kim", "test password").await?.id;
    home.set_identity(id, &kim.device.secret().unwrap().identity_info())
        .await?;
    let replacement = home.local_principal(&who.address, NET).await?.unwrap();
    assert_ne!(replacement.incarnation, who.incarnation);
    assert!(
        !org.db
            .resolved_at_upgrade(&room.id(), ORG, &replacement)
            .await?
    );
    let old = home.prior_member(NET, ORG, &q).await?.unwrap();
    assert_eq!(&old.account, who);
    assert!(old.ending.is_some());
    // Another waiting observer may first learn the account after it
    // closed. The home signature and a known verification key are
    // required even with a matching address, identity and credential.
    let late = Db::open_in_memory().await?;
    late.frozen_at_upgrade(&room.id()).await?;
    late.follow_room(&room.id(), NET, now()).await?;
    let observer = AppState::open(Arc::new(org.config.clone()), late.clone(), false).await?;
    assert!(!late.bind_prior(&q, &old, None, &[]).await?);
    let keys = observer
        .federation
        .as_ref()
        .unwrap()
        .verified_history(NET)
        .await?;
    let mut changed = old.clone();
    changed.account = replacement.clone();
    assert!(!late.bind_prior(&q, &changed, None, &keys).await?);
    assert!(late.bind_prior(&q, &old, None, &keys).await?);
    assert!(late.bind_prior(&q, &old, None, &keys).await?);
    assert!(late.resolved_at_upgrade(&room.id(), ORG, who).await?);
    assert!(
        Box::pin(resolve_prior(&state, &q, Some((&replacement, &kim.list))))
            .await?
            .is_none()
    );
    home.finish_prior_follow(&room.id(), "example.com").await?;
    assert!(home.prior_member(NET, ORG, &q).await?.is_some());
    home.finish_prior_follow(&room.id(), ORG).await?;
    assert!(home.prior_member(NET, ORG, &q).await?.is_none());
    home.forget_hub_room(&room.id(), ORG).await?;
    assert!(home.prior_member(NET, ORG, &q).await?.is_none());
    Ok(())
}
