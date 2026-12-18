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
    let staff = public::staff("Den", ORG, reach);
    assert!(
        org.db
            .create_channel("Den", ORG, &staff, public::operator(&org.db).await, reach)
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
        occupied: &[sam.slot.admission(0, Some(0))?],
        channel: &channel,
        installed: Some(&proposer),
    };
    let start = sam.device.start_group(&key, &base, &sam.slot)?;
    let at = sam.submit(&mut link, &first, &start).await?;
    let prior = start.head().open(&start.actor().device_key).unwrap();
    let base = Base {
        at: &at,
        previous: Some((start.head(), &prior)),
        occupied: std::slice::from_ref(start.actor()),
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
    let session = Some(second.binding.challenge.session);
    let Event::Snapshot {
        position,
        tree,
        snapshot,
        sealed_info,
        head,
        ..
    } = exchange(
        &mut link,
        2,
        session,
        Request::Snapshot {
            position: at.clone(),
        },
    )
    .await
    else {
        panic!("missing snapshot")
    };
    assert_eq!(position, at);
    assert_eq!(&head, start.head());
    let tree = *tree;
    let mut assembly =
        hermod_proto::objects::Assembly::new(tree.clone(), snapshot, crate::history::now())?;
    for index in 0..tree.count {
        let Event::Part { part } = exchange(
            &mut link,
            2,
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
    let keys = keys::published(&org.db, crate::history::now()).await?;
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
    assert_eq!(error(event(&mut link, 2).await), refused);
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
