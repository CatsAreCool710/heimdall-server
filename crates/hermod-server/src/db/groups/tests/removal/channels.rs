use super::*;
mod guests;
mod history_tests;
mod identity;
mod leaving;
mod moves;
mod owners;
mod restart;
use hermod_proto::{
    Reach,
    due::ActionKind,
    moderation::{Admin, Level, NextRoster, Policy},
    proposed::{Announcement, Cause, Superseding, matches_authorities},
    wire::Request,
};
pub(in crate::db) use owners::{Occupants, occupy};

async fn fetch(
    db: &Db,
    member: &Member,
    m: &hermod_proto::objects::Manifest,
) -> anyhow::Result<Option<Announcement>> {
    let mut bytes = vec![];
    for index in 0..m.count {
        let ask = Request::Fetch {
            manifest: m.clone(),
            index,
        };
        let Some(Event::Part { part }) = db
            .group_snapshot(member.user, &member.session, &ask)
            .await?
        else {
            return Ok(None);
        };
        assert_eq!(&part.manifest, m);
        assert_eq!(part.index, index);
        bytes.extend(part.bytes);
    }
    assert!(m.matches(&bytes));
    Ok(Some(serde_json::from_slice(&bytes)?))
}

struct Started {
    server: AppState,
    room: RoomKey,
    channel: Channel,
    kim: Member,
    bo: Member,
    owner: Admin,
    staff: ChannelState,
    start: Draft,
    successor: Option<Draft>,
    at: Position,
    key: Proposer,
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_lock_changes_the_position_without_evicting_an_existing_account()
-> anyhow::Result<()> {
    use hermod_proto::{AdminRequest, ChannelAction, ServerRole};
    let Started {
        server,
        room,
        kim,
        bo,
        at,
        start,
        key,
        ..
    } = start_public().await?;
    let db = &server.db;
    db.create_user("Pat", "a password").await?;
    assert!(db.set_role("Pat", Some(ServerRole::Admin)).await?);
    let pat = db.find_user("Pat").await?.unwrap();
    let permit = db
        .send_permit(&room.id(), kim.user, Some(&kim.session), Some(at.epoch))
        .await?
        .unwrap();
    let lock = |c: hermod_proto::ServerChannel, locked| AdminRequest::PublicChannelAction {
        reference: c.reference,
        revision: c.revision,
        operation: uuid::Uuid::now_v7().to_string(),
        change: ChannelAction::LockJoins { locked },
    };
    let request = lock(db.server_channels(|_| 0).await?.pop().unwrap(), true);
    for _ in 0..2 {
        assert!(db.control_channel(&server, &pat, &request).await?.is_ok());
    }
    assert!(permit.send(|| ()).is_none());
    let current = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    assert_eq!(current.at.revision, at.revision + 1);
    assert_eq!(current.at.control_revision, at.control_revision + 1);
    assert_eq!(current.at.epoch, at.epoch);
    assert!(
        db.send_permit(&room.id(), kim.user, Some(&kim.session), Some(at.epoch))
            .await?
            .is_some()
    );
    assert!(server.group_state(bo.user, &bo.session).await?.is_none());
    let mut check = current.head.attempt.clone();
    check.operation = Operation::Join;
    check.control_revision = current.at.control_revision;
    // The account must independently qualify, even for a direct commit.
    for (member, expected) in [(&kim, true), (&bo, false)] {
        assert_eq!(
            access(
                &mut *db.pool.acquire().await?,
                &member.session,
                &current.head.channel,
                &check
            )
            .await?,
            expected
        );
    }
    // A second device must be able to finish the complete external
    // join. A directory entry alone did not suffice for Bo above.
    let mut phone = another_phone(db, &kim, &at.group).await?;
    let state = phone.state(&server).await?;
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let base = Base {
        at: &current.at,
        previous: Some((&current.signed, &current.head)),
        installed: Some(&key),
        channel: &current.head.channel,
        occupied: &current.places,
    };
    let join = phone.device.join_group(
        &room,
        &base,
        &phone.slot,
        Join {
            snapshot: Snapshot {
                info: start.object(Object::SealedInfo).unwrap(),
                tree: &current.observer.tree()?,
            },
            note: b"",
            origin: &keys[0].origin(HOST),
            state: &state,
        },
    )?;
    let next = phone.commit(db, &room, &key, &join).await?;
    assert_eq!(next.epoch, at.epoch + 1);
    assert_eq!(next.control_revision, current.at.control_revision);
    let release = lock(db.server_channels(|_| 0).await?.pop().unwrap(), false);
    assert!(db.control_channel(&server, &pat, &release).await?.is_ok());
    assert!(server.group_state(bo.user, &bo.session).await?.is_some());
    assert!(
        !access(
            &mut *db.pool.acquire().await?,
            &kim.session,
            &current.head.channel,
            &check
        )
        .await?
    );
    Ok(())
}

pub(super) async fn another_phone(db: &Db, kim: &Member, group: &Group) -> anyhow::Result<Member> {
    let actor = &kim.session.binding().challenge.account;
    Member::enroll_device(db, group, kim.user, kim.secret.clone(), &actor.address).await
}

async fn start_public() -> anyhow::Result<Started> {
    public_room("bo", true).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_visitor_can_join_but_cannot_create_the_group() -> anyhow::Result<()> {
    let Started {
        server,
        kim,
        bo,
        channel,
        start,
        ..
    } = start_public().await?;
    let mut conn = server.db.pool.acquire().await?;
    let mut attempt = start.attempt().clone();
    assert_eq!(attempt.operation, Operation::Create);
    assert!(access(&mut conn, &kim.session, &channel, &attempt).await?);
    assert!(!access(&mut conn, &bo.session, &channel, &attempt).await?);
    attempt.operation = Operation::Join;
    assert!(access(&mut conn, &bo.session, &channel, &attempt).await?);
    Ok(())
}

async fn renewal(server: &AppState, kim: &mut Member, room: &RoomKey) -> anyhow::Result<Draft> {
    let db = &server.db;
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let state = kim.state(server).await?;
    let live = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &live.at,
        occupied: &live.places,
        installed: Some(&live.key),
        previous: Some((&live.signed, &live.head)),
        channel: &live.head.channel,
    };
    kim.device
        .synchronize(&base, &keys[0].origin(HOST), &state, |_, _| false)?;
    kim.device.renew_group(room, &base, &live.places[0])
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_change_after_confirmation_arrives_before_the_first_sweep() -> anyhow::Result<()>
{
    use crate::rooms::{binding::control, nomination::publish};
    use hermod_proto::RoomEvent;
    let Started {
        server,
        room,
        mut kim,
        key,
        ..
    } = start_public().await?;
    let (conn, proof, mut inbox) = super::nominations::connect(&server, &kim, &room).await?;
    let session = proof.binding.challenge.session;
    assert!(matches!(
        control(
            &server,
            conn,
            kim.user,
            Some(session),
            Request::State { room: room.id() }
        )
        .await?,
        Some(Event::State { .. })
    ));
    let draft = renewal(&server, &mut kim, &room).await?;
    let at = kim.commit(&server.db, &room, &key, &draft).await?;
    let _guard = server.room_locks.lock(&room.id()).await;
    for _ in 0..2 {
        publish(&server, &room.id(), crate::history::now(), false).await?;
    }
    let received = super::nominations::events(&mut inbox);
    let changes = received.iter().filter(|e| matches!(e, RoomEvent::Group {hub:None, answer}
        if matches!(answer.as_ref(), Event::Commit{record,head} if record.sequence == at.epoch && head == draft.head()))).count();
    assert_eq!(
        changes, 1,
        "expected the accepted commit exactly once, received {received:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_commit_limit_prunes_the_proof_and_receipt_in_the_accepting_write() -> anyhow::Result<()>
{
    use hermod_proto::objects::{REPLAY_COMMITS, REPLAY_DAYS};
    let Started {
        server,
        kim,
        room,
        start,
        ..
    } = start_public().await?;
    let db = &server.db;
    let room = room.id();
    let at: i64 = sqlx::query_scalar("SELECT accepted FROM group_replay WHERE room=?")
        .bind(&room)
        .fetch_one(&db.pool)
        .await?;
    let limit = i64::try_from(REPLAY_COMMITS)?;
    let day = i64::try_from(REPLAY_DAYS)? * 86400;
    for (head, time, kept) in [
        (limit, at + day - 1, 1_i64),
        (limit + 1, at, 0),
        (1, at + day, 0),
    ] {
        // Exercise the SQLite boundary directly, without moving the
        // clock or manufacturing a sequence of invalid MLS changes.
        let mut tx = db.begin_write().await?;
        replay::prune(&mut tx, &room, head, time).await?;
        for table in ["group_replay", "group_attempts"] {
            let query = format!("SELECT count(*) FROM {table} WHERE room=?");
            assert_eq!(
                sqlx::query_scalar::<_, i64>(&query)
                    .bind(&room)
                    .fetch_one(&mut *tx)
                    .await?,
                kept
            );
        }
        tx.rollback().await?;
        assert!(
            matches!(db.group_status(kim.user,&kim.session,start.attempt(),start.submission()).await?,
            Some(Event::Status{status}) if status.outcome==Outcome::Accepted)
        );
    }
    // Before scheduled cleanup a stale result cannot be served either.
    sqlx::query("UPDATE group_attempts SET at=? WHERE room=?")
        .bind(crate::history::now() - day)
        .bind(&room)
        .execute(&db.pool)
        .await?;
    unknown_attempt(db, &kim, &start).await?;
    Ok(())
}

async fn unknown_attempt(db: &Db, kim: &Member, draft: &Draft) -> anyhow::Result<()> {
    let a = draft.attempt();
    let digest = draft.submission();
    let mut conn = db.pool.acquire().await?;
    assert!(outcome(&mut conn, &kim.session, a, digest).await?.is_none());
    drop(conn);
    let Some(Event::Status { status }) = db.group_status(kim.user, &kim.session, a, digest).await?
    else {
        panic!("no answer for an unknown attempt")
    };
    assert_eq!(status.outcome, Outcome::Unknown);
    assert!(status.answers(a, digest));
    assert!(status.current.matches(a));
    assert!(status.winner.is_none());
    let mut other = a.clone();
    other.group.room = RoomKey::random().id();
    assert!(
        db.group_status(kim.user, &kim.session, &other, digest)
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_commit_budget_still_returns_the_saved_result() -> anyhow::Result<()> {
    use crate::throttle::COMMITS_PER_MINUTE;
    use hermod_proto::proposed::Reason;
    let Started {
        server,
        room,
        mut kim,
        bo,
        key,
        ..
    } = start_public().await?;
    let db = &server.db;
    let draft = renewal(&server, &mut kim, &room).await?;
    let first = draft.authorize(&kim.device, &kim.proof).unwrap();
    let at = kim.commit(db, &room, &key, &draft).await?;
    let later = renewal(&server, &mut kim, &room).await?;
    for part in later.parts() {
        assert!(matches!(
            db.stage_part(kim.user, &kim.session, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let next = later.authorize(&kim.device, &kim.proof).unwrap();
    let another = db.clone();
    // Drain the remaining burst directly through the shared governor.
    // The exact quota is checked independently of MLS execution time.
    let left = (0..=COMMITS_PER_MINUTE)
        .take_while(|_| another.commits.take(kim.user))
        .count();
    assert!(u32::try_from(left)? <= COMMITS_PER_MINUTE);
    assert!(another.commits.take(bo.user));
    let auth = room.auth_key();
    let submit = |change| db.group_submit(kim.user, &kim.session, change, &auth, &key);
    assert!(
        matches!(submit(&next).await?, Some(Event::Refused { request, reason:Reason::Unavailable }) if request == next.digest())
    );
    let prior = submit(&first).await?;
    assert!(
        matches!(&prior, Some(Event::Status{status}) if status.current == at && status.outcome == Outcome::Accepted)
    );
    assert!(
        db.group_status(kim.user, &kim.session, draft.attempt(), draft.submission())
            .await?
            == prior
    );
    unknown_attempt(db, &kim, &later).await?;
    assert_eq!(db.room_epoch(&room.id()).await?.unwrap(), at.epoch);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_proofs_wake_only_on_change_and_late_answers_never_restart_a_turn()
-> anyhow::Result<()> {
    let Started {
        server, room, kim, ..
    } = start_public().await?;
    super::nominations::renewal(&server, &room, &kim).await
}

async fn public_room(second: &str, rules_at_creation: bool) -> anyhow::Result<Started> {
    channel_room(second, rules_at_creation, false).await
}

async fn channel_room(
    second: &str,
    rules_at_creation: bool,
    private: bool,
) -> anyhow::Result<Started> {
    channel_in(
        Db::open_in_memory().await?,
        second,
        rules_at_creation,
        private,
    )
    .await
}

async fn channel_in(
    db: Db,
    second: &str,
    rules_at_creation: bool,
    private: bool,
) -> anyhow::Result<Started> {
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
    let room = if private {
        RoomKey::random()
    } else {
        RoomKey::for_channel("den", HOST, Reach::Federated)
    };
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let mut kim = Member::new(&db, &group, "kim").await?;
    let bo = Member::new(&db, &group, second).await?;
    let owner = Admin {
        address: "kim@example.org".into(),
        key: kim.secret.identity_key(),
        level: Level::Owner,
    };
    let roster = NextRoster::first(&room.id()).roster(vec![owner.clone()]);
    let mut staff = ChannelState::start(&room.id(), kim.secret.sign_roster(&roster)).unwrap();
    let rules = |version, roster, banned| Policy {
        private,
        room: room.id(),
        roster,
        version,
        banned,
        ..Default::default()
    };
    if rules_at_creation {
        let bans = if private {
            vec!["sam@example.net".into()]
        } else {
            vec![]
        };
        staff.policy = Some(kim.secret.sign_policy(&rules(1, 1, bans)));
    }
    if private {
        let maker = crate::db::Maker {
            user_id: kim.user,
            private_per_account: 0,
            staff: false,
        };
        assert_eq!(
            db.create_private_channel(HOST, &room.auth_key(), &staff, maker, Reach::Federated)
                .await?,
            Ok(true)
        );
    } else {
        assert!(
            db.create_channel(
                "den",
                HOST,
                &staff,
                crate::db::public::operator(&db).await,
                Reach::Federated
            )
            .await?
            .unwrap()
            .is_some()
        );
    }
    let (channel, start, at) = start_for(&server, &room, &mut kim, group, &key).await?;
    Ok(Started {
        server,
        room,
        channel,
        kim,
        bo,
        owner,
        staff,
        start,
        successor: None,
        at,
        key,
    })
}

async fn start_for(
    server: &AppState,
    room: &RoomKey,
    kim: &mut Member,
    group: Group,
    key: &Proposer,
) -> anyhow::Result<(Channel, Draft, Position)> {
    let Some(Event::Preparation {
        channel: Some(channel),
        control_revision,
        revision,
        ..
    }) = server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing channel")
    };
    let at = Position {
        group,
        epoch: 0,
        revision,
        control_revision,
    };
    let first = [kim.slot.admission(0, Some(0))?];
    let base = Base {
        at: &at,
        occupied: &first,
        channel: &channel,
        installed: Some(key),
        previous: None,
    };
    let start = kim.device.start_group(room, &base, &kim.slot)?;
    let at = kim.commit(&server.db, room, key, &start).await?;
    Ok((channel, start, at))
}

/// Exercise a directory move from a real, observed source. Each
/// fixture signs for the existing Owner and the destination room.
pub(in crate::db) struct Moving {
    db: Db,
    member: Member,
    room: String,
    epoch: u64,
}
impl Moving {
    pub(in crate::db) async fn start(
        db: &Db,
        room: &RoomKey,
        owner: &AccountSecret,
    ) -> anyhow::Result<Self> {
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
        let user = db.find_user("Kim").await?.unwrap().id;
        let group = Device::open(None).await?.fresh_group(room, 1)?;
        let mut member =
            Member::enroll_device(db, &group, user, owner.clone(), "kim@example.org").await?;
        let (_, _, at) = start_for(&server, room, &mut member, group, &key).await?;
        Ok(Self {
            db: db.clone(),
            member,
            room: room.id(),
            epoch: at.epoch,
        })
    }

    pub(in crate::db) async fn rebind(&mut self) -> anyhow::Result<()> {
        let current = self.db.device_list(self.member.user).await?.unwrap();
        let who = self.member.session.binding().challenge.account.clone();
        (self.member.proof, self.member.session) = Member::bind(
            &self.member.slot,
            &self.member.device,
            who,
            &self.room,
            &current,
        )?;
        Ok(())
    }

    pub(in crate::db) async fn to(
        &self,
        new_room: &str,
        name: Option<&str>,
        open: bool,
    ) -> Result<bool, String> {
        let mut state = self
            .db
            .channel_by_room(&self.room)
            .await
            .unwrap()
            .unwrap()
            .1
            .unwrap();
        let secret = &self.member.secret;
        let version = state
            .rules_for(&self.room, None)
            .map_or(1, |p| p.version + 1);
        let roster = state.admins(None).unwrap().roster.index;
        state.policy = Some(secret.sign_policy(&Policy {
            room: new_room.into(),
            version,
            roster,
            private: name.is_none(),
            ..Default::default()
        }));
        self.db
            .move_channel(&crate::db::ChannelMove {
                actor: Some((self.member.user, &self.member.session)),
                domain: HOST,
                open,
                room: &self.room,
                new_room,
                name,
                state: &state,
                epoch: self.epoch,
                data: b"sealed note",
                version,
                signature: &secret.sign_move(&self.room, new_room, version),
            })
            .await
            .unwrap()
    }
}

/// A committed self-join, before the new device returns for its state.
pub(in crate::db) async fn public_candidate()
-> anyhow::Result<(Db, AccountSecret, AccountSecret, Session)> {
    let (server, _, kim, bo, _) = joined_public("sam").await?;
    Ok((server.db.clone(), kim.secret, bo.secret, bo.session))
}

#[tokio::test(flavor = "multi_thread")]
async fn final_closure_targets_the_occupied_lifetime_and_rolls_back_with_erasure()
-> anyhow::Result<()> {
    let (server, room, mut kim, bo, place) = joined_public("bo").await?;
    super::closure::exercise(&server, &room, &mut kim, &bo, &place).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_turn_drops_audio_while_the_listener_rule_is_published() -> anyhow::Result<()> {
    use super::nominations::{connect, events};
    use hermod_proto::{
        RoomEvent,
        moderation::{PacketLength, VoiceQuality, listener_mark},
    };
    let (state, room, _, bo, place) = joined_public("bo").await?;
    let name = room.id();
    let (conn, _, mut rx) = connect(&state, &bo, &room).await?;
    for publish in [false, true] {
        let permit = state
            .db
            .send_permit(&name, bo.user, Some(&bo.session), None)
            .await?
            .unwrap();
        let mut rooms = state.rooms.lock();
        assert!(
            rooms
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
        assert!(matches!(
            events(&mut rx).as_slice(),
            [RoomEvent::TalkGranted { .. }]
        ));
        // Force both potential observers into the gap between the
        // writer's revocation and applying the new live settings.
        let guard = rooms.publishing_rules(&name);
        state.db.permits.pause(&name);
        assert!(permit.send(|| ()).is_none());
        assert!(!permit.recordable(crate::history::now()));
        rooms.expire_talks(std::time::Duration::from_secs(3600));
        rooms.audio(conn, &[], std::time::Instant::now());
        assert!(events(&mut rx).is_empty());
        if publish {
            rooms.set_listeners(&name, vec![listener_mark(&place.account.address)]);
        }
        drop(guard);
        rooms.stop_paused();
        let expected = if publish {
            "you are a Listener in this channel now"
        } else {
            "Sending is paused until the room's devices finish updating its keys."
        };
        assert!(matches!(events(&mut rx).as_slice(),
            [RoomEvent::TalkEnded{reason:Some(reason),..}] if reason==expected));
    }
    Ok(())
}

async fn joined_public(
    name: &str,
) -> anyhow::Result<(AppState, RoomKey, Member, Member, Admission)> {
    let Started {
        server,
        room,
        channel,
        mut kim,
        mut bo,
        start,
        at,
        key,
        ..
    } = public_room(name, false).await?;
    let db = server.db.clone();
    let before = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &at,
        previous: Some((&before.signed, &before.head)),
        occupied: &before.places,
        channel: &channel,
        installed: Some(&key),
    };
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let state = bo.state(&server).await?;
    let join = bo.device.join_group(
        &room,
        &base,
        &bo.slot,
        Join {
            snapshot: Snapshot {
                info: start.object(Object::SealedInfo).unwrap(),
                tree: &before.observer.tree()?,
            },
            note: b"",
            origin: &keys[0].origin(HOST),
            state: &state,
        },
    )?;
    bo.commit(&db, &room, &key, &join).await?;
    assert_eq!(
        kim.device
            .receive_change(&room, &base, &delivery(&join, &[]), |_, _| unreachable!())?,
        Applied::Merged
    );
    Ok((server, room, kim, bo, join.actor().clone()))
}

#[tokio::test(flavor = "multi_thread")]
async fn adoption_checks_effective_bans_and_dates_the_first_verified_tree() -> anyhow::Result<()> {
    use crate::db::groups::channels;
    let (db, kim, _, sam) = public_candidate().await?;
    let name = sam.binding().challenge.room.clone();
    let room = &name;
    let mut staff = db.channel_by_room(room).await?.unwrap().1.unwrap();
    staff.policy = Some(kim.sign_policy(&Policy {
        room: room.clone(),
        version: 1,
        roster: 1,
        banned: vec![sam.binding().challenge.account.address.clone()],
        ..Policy::default()
    }));
    db.set_channel_state(HOST, room, &staff).await?;
    let mut tx = db.begin_write().await?;
    let live = live::Live::load(&mut tx, room).await?.unwrap();
    let mut places = live.places.clone();
    let sam = places
        .iter_mut()
        .find(|a| a.account == sam.binding().challenge.account)
        .unwrap();
    // Model the output of Predecessor::admissions. At cutover no
    // policy edits or historical arrival epochs have been observed.
    sam.admitted = None;
    let sam = sam.clone();
    sqlx::query("UPDATE group_admissions SET admission=? WHERE room=? AND leaf=?")
        .bind(serde_json::to_vec(&sam)?)
        .bind(room)
        .bind(sam.leaf)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM removal_causes WHERE room=?")
        .bind(room)
        .execute(&mut *tx)
        .await?;
    let pin = channels::Rules::load(&mut tx, &live).await?.unwrap();
    let first = live.at.epoch;
    let kick = |epoch| Cause::Kick {
        action: kim.sign_channel_action(
            room,
            (&live.at.group.group, epoch),
            &sam.account.address,
            ActionKind::Kick,
            crate::history::now() as u64,
        ),
        authority: pin.head.clone(),
    };
    assert!(!channels::verified(&mut tx, &live, &sam, &kick(first), &pin.roster).await?);
    channels::adopted(
        &mut tx,
        room,
        &live.head.channel,
        &places,
        i64::try_from(first)?,
    )
    .await?;
    assert!(channels::verified(&mut tx, &live, &sam, &kick(first), &pin.roster).await?);
    assert!(!channels::verified(&mut tx, &live, &sam, &kick(first - 1), &pin.roster).await?);
    let mut reused = sam.clone();
    reused.membership_key[0] ^= 1;
    assert!(!channels::verified(&mut tx, &live, &reused, &kick(first), &pin.roster).await?);
    let rows = sqlx::query("SELECT source, cause FROM removal_causes WHERE room=?")
        .bind(room)
        .fetch_all(&mut *tx)
        .await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Admission>(rows[0].try_get("source")?)?,
        sam
    );
    let evidence: hermod_proto::proposed::Evidence =
        serde_json::from_slice(rows[0].try_get("cause")?)?;
    assert!(matches!(evidence.source, Cause::Ban { .. }));
    assert!(channels::verified(&mut tx, &live, &sam, &evidence.source, &pin.roster).await?);
    tx.rollback().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lifted_ban_cannot_cancel_a_kick_and_replay_keeps_the_original_staff()
-> anyhow::Result<()> {
    let Started {
        server,
        room,
        channel,
        mut kim,
        mut bo,
        owner,
        mut staff,
        start,
        at,
        key,
        ..
    } = start_public().await?;
    let db = server.db.clone();
    let first_roster = staff.rosters[0].clone();
    let first = [kim.slot.admission(0, Some(0))?];
    let rules = |version, roster, banned| Policy {
        room: room.id(),
        roster,
        version,
        banned,
        ..Default::default()
    };
    let before = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &at,
        previous: Some((&before.signed, &before.head)),
        occupied: &first,
        channel: &channel,
        installed: Some(&key),
    };
    let keys = crate::federation::keys::published(&db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let state = bo.state(&server).await?;
    let join = bo.device.join_group(
        &room,
        &base,
        &bo.slot,
        Join {
            snapshot: Snapshot {
                info: start.object(Object::SealedInfo).unwrap(),
                tree: &before.observer.tree()?,
            },
            // A public self-join never carries a private invitation.
            note: b"",
            origin: &origin,
            state: &state,
        },
    )?;
    let at = bo.commit(&db, &room, &key, &join).await?;
    assert_eq!(
        kim.device
            .receive_change(&room, &base, &delivery(&join, &[]), |_, _| unreachable!())?,
        Applied::Merged
    );
    let place = join.actor();
    let now = crate::history::now();
    let action = |secret: &AccountSecret, epoch| {
        secret.sign_channel_action(
            &room.id(),
            (&at.group.group, epoch),
            &place.account.address,
            ActionKind::Kick,
            now as u64,
        )
    };
    for bad in [
        action(&bo.secret, at.epoch),
        action(&kim.secret, at.epoch - 1),
        action(&kim.secret, at.epoch + 1),
    ] {
        assert_eq!(db.signed_kick(&room.id(), &bad, now).await?, Some(false));
    }
    staff.policy = Some(
        kim.secret
            .sign_policy(&rules(2, 1, vec![place.account.address.clone()])),
    );
    db.set_channel_state(HOST, &room.id(), &staff).await?;
    let Some(Event::Evidence { manifest: old }) =
        server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing ban")
    };
    assert!(fetch(&db, &bo, &old).await?.is_none());
    let ann = fetch(&db, &kim, &old).await?.unwrap();
    let ban = ann.state.open(&origin.key.key).unwrap();
    assert_eq!(ban.available.len(), 1);
    assert!(matches!(ban.available[0].source, Cause::Ban { .. }));
    assert_eq!(ban.proposals[0].target.place, *place);
    assert_eq!(ann.rosters, std::slice::from_ref(&first_roster));
    let kick = action(&kim.secret, at.epoch);
    assert_eq!(db.signed_kick(&room.id(), &kick, now).await?, Some(true));
    assert!(fetch(&db, &kim, &old).await?.is_none());
    let Some(Event::Evidence { manifest: both }) =
        server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing overlap")
    };
    let signed_both = fetch(&db, &kim, &both).await?.unwrap().state;
    let overlapping = signed_both.open(&origin.key.key).unwrap();
    assert_eq!(overlapping.proposals.len(), 1);
    assert_eq!(overlapping.proposals[0].target.overlaps.len(), 1);
    let active = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    kim.device.synchronize(
        &Base {
            at: &active.at,
            occupied: &active.places,
            previous: Some((&active.signed, &active.head)),
            ..base
        },
        &origin,
        &signed_both,
        |_, _| false,
    )?;
    // Re-sign without the ban under a later roster. The kick still
    // needs the staff list that was in force at its own epoch.
    let next = staff.admins(None).unwrap().next().unwrap().roster(vec![
        owner,
        Admin {
            address: "sam@hermod.test".into(),
            level: Level::Moderator,
            key: AccountSecret::generate().identity_key(),
        },
    ]);
    assert!(staff.extend(kim.secret.sign_roster(&next)));
    staff.policy = Some(kim.secret.sign_policy(&rules(3, 2, vec![])));
    db.set_channel_state(HOST, &room.id(), &staff).await?;
    assert!(fetch(&db, &kim, &both).await?.is_none());
    let Some(Event::Evidence { manifest: current }) =
        server.group_state(kim.user, &kim.session).await?
    else {
        panic!("missing kick")
    };
    let ann = fetch(&db, &kim, &current).await?.unwrap();
    let pending = ann.state.open(&origin.key.key).unwrap();
    assert!(matches!(pending.available[0].source, Cause::Kick { .. }));
    assert!(pending.proposals[0].target.overlaps.is_empty());
    assert_eq!(
        pending.proposals[0].target.reference,
        ban.proposals[0].target.reference
    );
    assert!(
        pending
            .canceled
            .iter()
            .any(|c| c.cause == ban.available[0].id
                && matches!(c.superseding, Superseding::Rules { .. }))
    );
    assert!(matches_authorities(&pending.available, &ann.rosters));
    assert_eq!(ann.rosters, std::slice::from_ref(&first_roster));
    let current = live::Live::load(&mut *db.pool.acquire().await?, &room.id())
        .await?
        .unwrap();
    let base = Base {
        at: &current.at,
        occupied: &current.places,
        previous: Some((&current.signed, &current.head)),
        ..base
    };
    let mut canceled = Vec::new();
    kim.device.synchronize(&base, &origin, &ann.state, |target, c| {
        canceled.push(c.cause);
        matches!(&c.superseding, Superseding::Rules { rules, authority }
            if target.place == *place && staff.policy.as_ref() == Some(rules)
                && authority.channel == channel && authority.revision == current.at.control_revision
                && authority.binds(staff.rosters.last().unwrap(), Some(rules))
                && staff.rules_for(&room.id(), None).is_some_and(|p| p.allows(&place.account.address)))
    })?;
    assert_eq!(canceled, [ban.available[0].id]);
    let removal = kim
        .device
        .carry_batch(&room, &base, &first[0], true, |a, e| {
            e.source.covers_kick(a, &current.at, None)
                && e.source.authorized_action(
                    e.source.authority().unwrap(),
                    &first_roster,
                    &room.id(),
                    &a.account.address,
                )
        })?;
    let at = kim.commit(&db, &room, &key, &removal).await?;
    let data = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT evidence FROM group_replay WHERE room=? AND epoch=?",
    )
    .bind(room.id())
    .bind(at.epoch as i64)
    .fetch_one(&db.pool)
    .await?;
    let saved: replay::Saved = serde_json::from_slice(&data)?;
    assert_eq!(saved.evidence.proposals, pending.proposals);
    assert_eq!(saved.evidence.rosters, [first_roster]);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM removal_causes")
            .fetch_one(&db.pool)
            .await?,
        0
    );
    Ok(())
}
