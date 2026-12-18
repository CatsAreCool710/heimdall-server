//! Put a real signed invitation in an accepted MLS self-join.
use super::*;

pub(in crate::db) struct Occupants {
    pub(in crate::db) position: Position,
    server: AppState,
    owner: Option<Member>,
    candidate: Member,
    admission: Draft,
}

impl Occupants {
    pub(in crate::db) async fn add_sibling(&mut self, room: &RoomKey) -> anyhow::Result<()> {
        let db = &self.server.db;
        let mut other = another_phone(db, &self.candidate, &self.position.group).await?;
        let prior = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
            .await?
            .unwrap();
        let base = Base {
            channel: &prior.head.channel,
            at: &prior.at,
            installed: Some(&prior.key),
            previous: Some((&prior.signed, &prior.head)),
            occupied: &prior.places,
        };
        let (join, position) = Box::pin(join(&self.server, room, &mut other, &prior.key)).await?;
        let owner = self.owner.as_mut().unwrap();
        assert_eq!(
            owner.device.receive_change(
                room,
                &base,
                &delivery(&join, &[]),
                |_, _| unreachable!()
            )?,
            Applied::Merged
        );
        self.position = position;
        Ok(())
    }

    pub(in crate::db) async fn depart(mut self, room: &RoomKey) -> anyhow::Result<()> {
        let db = &self.server.db;
        let place = self.admission.actor();
        let left = self.candidate.device.depart(place).unwrap();
        assert!(matches!(
            db.departure(place, left, self.candidate.user, HOST).await?,
            Some(Event::Received { .. })
        ));
        let mut kim = self.owner.take().unwrap();
        let pending = kim.state(&self.server).await?;
        let keys = crate::federation::keys::published(db, crate::history::now()).await?;
        let origin = keys[0].origin(HOST);
        let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
            .await?
            .unwrap();
        let base = Base {
            channel: &live.head.channel,
            at: &live.at,
            installed: Some(&live.key),
            previous: Some((&live.signed, &live.head)),
            occupied: &live.places,
        };
        kim.device
            .synchronize(&base, &origin, &pending, |_, _| false)?;
        let change = kim.device.carry_batch(
            room,
            &base,
            live.member(&kim.session).unwrap(),
            true,
            |p, e| e.source.covers_departure(p),
        )?;
        let at = kim.commit(db, room, &live.key, &change).await?;
        let after = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
            .await?
            .unwrap();
        assert_eq!(after.at, at);
        assert_eq!(after.places.len() + 1, live.places.len());
        assert!(!after.places.contains(place));
        assert!(after.member(&kim.session).is_some());
        Ok(())
    }
}

pub(in crate::db) async fn occupy(
    db: &Db,
    room: &RoomKey,
    owner: &AccountSecret,
    member: &AccountSecret,
    candidate: &hermod_proto::binding::Account,
) -> anyhow::Result<Box<Occupants>> {
    let server = AppState::open(
        Arc::new(Config {
            domain: HOST.into(),
            ..Default::default()
        }),
        db.clone(),
        false,
    )
    .await?;
    let key = server.key_log.current_proposer().await?;
    let current = live::Live::load(&mut *db.pool.acquire().await?, &room.id()).await?;
    let mut original = None;
    let group = if let Some(live) = current {
        live.at.group
    } else {
        let group = Device::open(None).await?.fresh_group(room, 1)?;
        let id = db.find_user("kim").await?.unwrap().id;
        let mut kim =
            Member::enroll_device(db, &group, id, owner.clone(), "kim@example.org").await?;
        let (channel, start, position) =
            Box::pin(start_for(&server, room, &mut kim, group.clone(), &key)).await?;
        original = Some((kim, channel, start, position));
        group
    };
    let local = hermod_proto::account_of_server(&candidate.address, HOST).unwrap();
    let user = db
        .find_user(local.split('@').next().unwrap())
        .await?
        .unwrap()
        .id;
    let mut sam =
        Member::enroll_device(db, &group, user, member.clone(), &candidate.address).await?;
    let (admission, position) = Box::pin(join(&server, room, &mut sam, &key)).await?;
    let owner = if let Some((mut kim, channel, start, prior)) = original {
        let head = start.head().open(&start.actor().device_key).unwrap();
        let base = Base {
            at: &prior,
            previous: Some((start.head(), &head)),
            occupied: std::slice::from_ref(start.actor()),
            channel: &channel,
            installed: Some(&key),
        };
        assert_eq!(
            kim.device.receive_change(
                room,
                &base,
                &delivery(&admission, &[]),
                |_, _| unreachable!()
            )?,
            Applied::Merged
        );
        Some(kim)
    } else {
        None
    };
    Ok(Box::new(Occupants {
        position,
        server,
        owner,
        candidate: sam,
        admission,
    }))
}

pub(super) async fn join(
    server: &AppState,
    room: &RoomKey,
    member: &mut Member,
    key: &Proposer,
) -> anyhow::Result<(Draft, Position)> {
    let db = &server.db;
    let (accept, ticket) = db.join_of(&room.id(), member.user).await?.unwrap();
    let note = hermod_proto::JoinNote {
        ticket,
        accept: Some(accept),
    };
    let state = member.state(server).await?;
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &live.at,
        channel: &live.head.channel,
        previous: Some((&live.signed, &live.head)),
        occupied: &live.places,
        installed: Some(key),
    };
    let info: Vec<u8> = sqlx::query_scalar("SELECT sealed_info FROM public_heads WHERE room=?")
        .bind(room.id())
        .fetch_one(&db.pool)
        .await?;
    let draft = member.device.join_group(
        room,
        &base,
        &member.slot,
        Join {
            snapshot: Snapshot {
                info: &info,
                tree: &live.observer.tree()?,
            },
            note: &note.to_bytes(),
            state: &state,
            origin: &keys[0].origin(HOST),
        },
    )?;
    let at = member.commit(db, room, key, &draft).await?;
    assert_eq!(
        db.acknowledge_place(member.user, &member.session).await?,
        Some(at.epoch)
    );
    Ok((draft, at))
}

impl Db {
    pub(crate) async fn read_join(
        &self,
        user: i64,
        session: &Session,
        at: &Position,
        leaf: u32,
    ) -> anyhow::Result<hermod_proto::restart::AdmissionProof> {
        let position = at.clone();
        let Some(Event::Snapshot { snapshot, .. }) = self
            .group_snapshot(
                user,
                session,
                &Request::Snapshot {
                    position: position.clone(),
                },
            )
            .await?
        else {
            panic!("snapshot")
        };
        let Some(Event::Evidence { manifest }) = self
            .group_snapshot(
                user,
                session,
                &Request::AdmissionProof {
                    position,
                    snapshot,
                    leaf,
                },
            )
            .await?
        else {
            panic!("admission")
        };
        let mut data = vec![];
        for index in 0..manifest.count {
            let Some(Event::Part { part }) = self
                .group_snapshot(
                    user,
                    session,
                    &Request::Fetch {
                        manifest: manifest.clone(),
                        index,
                    },
                )
                .await?
            else {
                panic!("part")
            };
            assert_eq!(part.manifest, manifest);
            data.extend(part.bytes);
        }
        assert!(manifest.matches(&data));
        Ok(serde_json::from_slice(&data)?)
    }
}
