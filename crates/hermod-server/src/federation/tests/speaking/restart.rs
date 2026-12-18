//! A home offline throughout activation receives the minimum signed
//! control evidence over a fresh link, without opening the former room.
use super::*;
mod grants;
use crate::{
    AppState,
    history::now,
    hub::{OutRx, Outbound, out_queue},
    rooms::Sink,
};
use hermod_e2ee::round::restart::{Recovery, Right};
use hermod_mls::coverage::{Frozen, Review as Coverage};
use hermod_proto::{
    JoinTicket, ServerMessage, TicketTerms,
    binding::{Admission, Pending, Session},
    control::succession::replay::{Evidence as SavedPlace, Grant},
    moderation::{Admin, ChannelState, Level, NextRoster, Policy},
    objects::Manifest,
    proposed::Evidence,
    restart::{Basis, RestartPage, approval::Review, replay::Anchor},
};

pub(super) fn session(
    phone: &Phone,
    room: &RoomKey,
    home: &str,
    slot: &Enrollment,
) -> anyhow::Result<(Session, Proof)> {
    let pending = Pending::issue(
        ORG.into(),
        home.into(),
        phone.login.account.clone(),
        room.id(),
        Id::fresh(),
        now(),
    )
    .unwrap();
    let proof = slot.proof(&phone.device, ORG, pending.challenge(), &phone.list)?;
    Ok((
        pending.accept(proof.clone(), &phone.list, now()).unwrap(),
        proof,
    ))
}

struct Removed<'a> {
    lists: [&'a hermod_proto::SignedDeviceList; 3],
    closure: Option<&'a hermod_proto::control::Origin<'a>>,
    saw_closure: bool,
}
impl Coverage for Removed<'_> {
    fn admission_proofs(&mut self, p: &RestartPage) -> bool {
        p.supporting.is_empty() && p.admissions.is_empty()
    }
    fn supported(&mut self, a: &Admission, e: &Evidence) -> bool {
        if let Some(home) = self.closure
            && e.source.covers_closure(a, home, now())
        {
            self.saw_closure = true;
            return true;
        }
        self.lists
            .iter()
            .any(|list| e.source.covers_delisting(a, list))
    }
}

async fn read(
    state: &AppState,
    user: i64,
    binding: &Session,
    m: &Manifest,
) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for index in 0..m.count {
        let ask = Request::Fetch {
            manifest: m.clone(),
            index,
        };
        let Some(Event::Part { part }) = state.restart_state(user, binding, &ask).await? else {
            panic!("missing restart part")
        };
        assert_eq!(part.manifest, *m);
        bytes.extend(part.bytes);
    }
    assert!(m.matches(&bytes));
    Ok(bytes)
}

async fn send_home(
    home: &AppState,
    kim: &Phone,
    session: Option<Id>,
    action: Request,
) -> anyhow::Result<()> {
    let user = home.db.find_user("kim").await?.unwrap().id;
    let ask = RoomRequest::Group {
        hub: Some(ORG.into()),
        session,
        action: Box::new(action),
    };
    assert!(
        crate::federation::follow::route(home, kim.conn, user, &[7; 32], ask)
            .await
            .is_none()
    );
    Ok(())
}

async fn exchange_home(
    home: &AppState,
    kim: &Phone,
    rx: &mut OutRx,
    session: Option<Id>,
    action: Request,
) -> anyhow::Result<Event> {
    send_home(home, kim, session, action).await?;
    let Some(Outbound::Text(bytes)) =
        tokio::time::timeout(Duration::from_secs(25), rx.recv()).await?
    else {
        panic!("missing reply")
    };
    let reply: ServerMessage = serde_json::from_str(&bytes)?;
    let ServerMessage::Room {
        event: RoomEvent::Group {
            hub: Some(host),
            answer,
        },
    } = reply
    else {
        panic!("expected group reply")
    };
    assert_eq!(host, ORG);
    Ok(*answer)
}

async fn create(
    state: &AppState,
    room: &RoomKey,
    group: &Group,
    ana: &mut Phone,
) -> anyhow::Result<(ChannelState, Draft)> {
    let db = &state.db;
    let user = db.find_user("ana").await?.unwrap().id;
    let secret = ana.device.secret().unwrap();
    let roster = NextRoster::first(&room.id()).roster(vec![Admin {
        address: ana.login.account.address.clone(),
        key: secret.identity_key(),
        level: Level::Owner,
    }]);
    let rules = Policy {
        private: true,
        room: room.id(),
        version: 1,
        roster: 1,
        talk_limit: 30,
        ..Default::default()
    };
    let staff = ChannelState::start_with(
        &room.id(),
        secret.sign_roster(&roster),
        Some(secret.sign_policy(&rules)),
        true,
    )
    .unwrap();
    let maker = crate::db::Maker {
        user_id: user,
        private_per_account: 0,
        staff: false,
    };
    assert_eq!(
        db.create_private_channel(ORG, &room.auth_key(), &staff, maker, Reach::Federated)
            .await?,
        Ok(true)
    );
    let (bound, proof) = session(ana, room, ORG, &ana.slot)?;
    let Some(Event::Preparation {
        channel: Some(channel),
        revision,
        control_revision,
        ..
    }) = state.group_state(user, &bound).await?
    else {
        panic!("missing channel")
    };
    let key = state.key_log.current_proposer().await?;
    let base = Base {
        at: &Position {
            group: group.clone(),
            epoch: 0,
            revision,
            control_revision,
        },
        channel: &channel,
        occupied: &[ana.slot.admission(0, Some(0))?],
        installed: Some(&key),
        previous: None,
    };
    let draft = ana.device.start_group(room, &base, &ana.slot)?;
    for part in draft.parts() {
        assert!(matches!(
            db.stage_part(user, &bound, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let mutation = draft.authorize(&ana.device, &proof).unwrap();
    let Some(Event::Status { status }) = db
        .group_submit(user, &bound, &mutation, &room.auth_key(), &key)
        .await?
    else {
        panic!("failed creation")
    };
    assert!(ana.device.settle(&status)?);
    Ok((staff, draft))
}

async fn replace(db: &Db, log: &KeyLog, group: &Group, ana: &mut Phone) -> anyhow::Result<Device> {
    let mut new = Device::open(None).await?;
    let who = &ana.login.account;
    let secret = ana.device.secret().unwrap().clone();
    new.bind(&who.address).await?;
    new.set_secret(secret.clone()).await?;
    ana.list = secret.sign_device_list(
        &who.address,
        2,
        vec![DeviceEntry {
            device: new.id().into(),
            key: new.device_key(),
        }],
    );
    let user = db
        .find_user(who.address.split('@').next().unwrap())
        .await?
        .unwrap()
        .id;
    let (name, _) = hermod_proto::split_address(&who.address);
    assert!(log.set_device_list(user, name, 2, &ana.list).await?);
    ana.slot = new.enroll(who, group)?;
    ana.login.device = new.id().into();
    Ok(std::mem::replace(&mut ana.device, new))
}

// Use the same signed control mutations and live device bindings as
// the two parties. Kim's home remains offline for the entire change.
async fn ownership(
    state: &AppState,
    room: &RoomKey,
    phone: &Phone,
    user: i64,
    select: Option<&str>,
    offer: Option<hermod_proto::record::Digest>,
    action: impl FnOnce(hermod_proto::wire::OwnershipView) -> hermod_proto::wire::Change,
) -> anyhow::Result<()> {
    use hermod_proto::binding::{Attempt, Operation};
    let (bound, proof) = session(phone, room, ORG, &phone.slot)?;
    let Some(Event::Ownership { view }) = state.db.owner_view(user, &bound, select, offer).await?
    else {
        panic!("missing ownership view")
    };
    let Some(Event::State { state: signed }) = state.group_state(user, &bound).await? else {
        panic!("missing control position")
    };
    let keys = keys::published(&state.db, now()).await?;
    let at = signed.open(&keys[0].key).unwrap().position;
    let attempt = Attempt {
        group: at.group,
        revision: at.revision,
        base: at.epoch,
        control_revision: view.head.revision,
        attempt: Id::fresh(),
        operation: Operation::Control,
    };
    let mutation = phone
        .device
        .authorize_change(&proof, attempt, serde_json::to_vec(&action(*view))?)
        .unwrap();
    assert!(matches!(
        state.db.owner_submit(user, &bound, &mutation).await?,
        Some(Event::Received { .. })
    ));
    Ok(())
}

async fn join(
    state: &AppState,
    room: &RoomKey,
    phone: &mut Phone,
    user: i64,
    old: &[Draft],
) -> anyhow::Result<(Draft, Position)> {
    let db = &state.db;
    let (bound, proof) = session(phone, room, if user < 0 { NET } else { ORG }, &phone.slot)?;
    let key = state.key_log.current_proposer().await?;
    let keys = keys::published(db, now()).await?;
    let origin = keys[0].origin(ORG);
    let Some(Event::State { state: signed }) = state.group_state(user, &bound).await? else {
        panic!("missing state")
    };
    let at = signed.open(&origin.key.key).unwrap().position;
    let Some(Event::Snapshot { head, tree, .. }) = db
        .group_snapshot(
            user,
            &bound,
            &Request::Snapshot {
                position: at.clone(),
            },
        )
        .await?
    else {
        panic!("missing tree")
    };
    let mut bytes = Vec::new();
    for index in 0..tree.count {
        let Some(Event::Part { part }) = db
            .group_snapshot(
                user,
                &bound,
                &Request::Fetch {
                    manifest: *tree.clone(),
                    index,
                },
            )
            .await?
        else {
            panic!("missing tree part")
        };
        assert_eq!(part.manifest, *tree);
        bytes.extend(part.bytes);
    }
    assert!(tree.matches(&bytes));
    let last = old.last().unwrap();
    assert_eq!(&head, last.head());
    let previous = head.open(&last.actor().device_key).unwrap();
    let places: Vec<_> = old.iter().map(|d| d.actor().clone()).collect();
    let base = Base {
        channel: &previous.channel,
        at: &at,
        previous: Some((&head, &previous)),
        installed: Some(&key),
        occupied: &places,
    };
    let (accept, ticket) = db.join_of(&room.id(), user).await?.unwrap();
    let note = hermod_proto::JoinNote {
        ticket,
        accept: Some(accept),
    };
    let draft = phone.device.join_group(
        room,
        &base,
        &phone.slot,
        Join {
            snapshot: Snapshot {
                tree: &bytes,
                info: last.object(Object::SealedInfo).unwrap(),
            },
            note: &note.to_bytes(),
            origin: &origin,
            state: &signed,
        },
    )?;
    for part in draft.parts() {
        assert!(matches!(
            db.stage_part(user, &bound, part).await?,
            Some(Event::Received { .. })
        ));
    }
    let mutation = draft.authorize(&phone.device, &proof).unwrap();
    let Some(Event::Status { status }) = db
        .group_submit(user, &bound, &mutation, &room.auth_key(), &key)
        .await?
    else {
        panic!("missing admission")
    };
    assert_eq!(status.outcome, Outcome::Accepted);
    assert!(phone.device.settle(&status)?);
    assert!(db.acknowledge_place(user, &bound).await?.is_some());
    Ok((draft, status.current))
}

struct Reviewer<'a> {
    kim: Option<&'a mut Phone>,
    user: i64,
    prior: &'a ChannelState,
    pin: &'a hermod_proto::moderation::RosterPin,
    history: &'a mut Vec<Draft>,
}

async fn succeed(
    state: &AppState,
    room: &RoomKey,
    group: &Group,
    ana: &mut Phone,
    reviewer: Reviewer<'_>,
) -> anyhow::Result<(Phone, ChannelState, SavedPlace)> {
    use hermod_proto::{
        control::{
            Change, OwnerChange, Reply, rules_hash,
            transfer::{Carried, ContinueRoster},
        },
        record::Digest,
        wire::Change as Action,
    };
    let db = &state.db;
    let owner_id = db.find_user("ana").await?.unwrap().id;
    let mut bo = Phone::registered(db, &state.key_log, group, 3, "bo", ORG).await?;
    let local = db.find_user("bo").await?.unwrap().id;
    let candidate = &bo.login.account;
    let ticket = JoinTicket::random();
    let issuer = ana.device.secret().unwrap();
    let signed = issuer.sign_ticket(
        &room.id(),
        &ana.login.account.address,
        (&ticket.hash(), &ticket.key()),
        &TicketTerms {
            label: Some("Bo's invitation".into()),
            ..Default::default()
        },
        clock(),
    );
    let incoming = bo.device.secret().unwrap();
    let acceptance =
        incoming.sign_join_accept(&room.id(), &candidate.address, &ticket, 0, false, clock());
    db.join_with_ticket(&room.id(), local, &acceptance, &signed, None, false)
        .await?;
    let (draft, at) = Box::pin(join(state, room, &mut bo, local, reviewer.history)).await?;
    let key = state.key_log.current_proposer().await?;
    let last = reviewer.history.last().unwrap();
    let previous = last.head().open(&last.actor().device_key).unwrap();
    let old: Vec<_> = reviewer.history.iter().map(|d| d.actor().clone()).collect();
    let a = draft.attempt();
    let before = Position {
        group: group.clone(),
        epoch: a.base,
        revision: a.revision,
        control_revision: a.control_revision,
    };
    let base = Base {
        channel: &previous.channel,
        at: &before,
        previous: Some((last.head(), &previous)),
        installed: Some(&key),
        occupied: &old,
    };
    let delivery = hermod_e2ee::replay::Delivery {
        attempt: a,
        actor: draft.actor(),
        head: draft.head(),
        wire: draft.object(Object::Commit).unwrap(),
        sealed_join: draft.object(Object::SealedJoin),
        proposals: &[],
        replacement: None,
    };
    let (reader, user) = if let Some(kim) = reviewer.kim {
        assert_eq!(
            kim.device
                .receive_change(room, &base, &delivery, |_, _| unreachable!())?,
            hermod_e2ee::Applied::Merged
        );
        (session(kim, room, NET, &kim.slot)?.0, reviewer.user)
    } else {
        (session(ana, room, ORG, &ana.slot)?.0, owner_id)
    };
    let ordinary = db.read_join(user, &reader, &at, draft.actor().leaf).await?;
    let mut places = old;
    places.push(draft.actor().clone());
    let joined = draft.head().open(&draft.actor().device_key).unwrap();
    let current = Base {
        at: &at,
        channel: &previous.channel,
        previous: Some((draft.head(), &joined)),
        installed: Some(&key),
        occupied: &places,
    };
    let admins = reviewer
        .prior
        .admins_at(Some(reviewer.pin), ORG, true)
        .unwrap();
    let (member, proof) = room
        .invited_member(&current, draft.actor(), &ordinary, |n| {
            let signer = admins.roster.admin(&ana.login.account.identity)?;
            (signer.level == Level::Owner && n.ticket.as_ref()?.by == signer.address).then_some((
                reviewer.history[0].attempt().group.room.as_str(),
                ana.login.account.identity,
            ))
        })
        .unwrap();
    let admission = SavedPlace::new(
        member,
        ana.login.account.clone(),
        proof,
        a.control_revision,
        None,
        Grant::Unobserved,
    );
    let candidate = &bo.login.account;
    let incoming = bo.device.secret().unwrap();
    let mut offered = None;
    Box::pin(ownership(
        state,
        room,
        ana,
        owner_id,
        Some(&candidate.address),
        None,
        |v| {
            assert_eq!(v.place, Some(proof));
            let offer = issuer
                .sign_conditional_change(
                    &OwnerChange {
                        assignment: v.assignment,
                        actor: ana.login.account.clone(),
                        authority: v.head,
                        operation: Id::fresh(),
                        change: Change::SuccessorOffer {
                            candidate: candidate.clone(),
                        },
                    },
                    member,
                    v.place.unwrap(),
                    None,
                )
                .unwrap();
            let Action::Conditional { request, .. } = &offer else {
                panic!()
            };
            offered = Some(request.digest());
            offer
        },
    ))
    .await?;
    let offer = offered.unwrap();
    Box::pin(ownership(state, room, &bo, local, None, Some(offer), |v| {
        assert_eq!(v.place, Some(proof));
        incoming
            .sign_conditional_change(
                &OwnerChange {
                    assignment: v.assignment,
                    actor: candidate.clone(),
                    authority: v.head,
                    operation: Id::fresh(),
                    change: Change::SuccessorReply {
                        offer,
                        answer: Reply::Accept,
                    },
                },
                member,
                v.place.unwrap(),
                Some((v.pending.as_ref().unwrap(), v.conditional.as_ref().unwrap())),
            )
            .unwrap()
    }))
    .await?;
    replace(db, &state.key_log, group, ana).await?;
    db.operator_closure(owner_id, &state.config).await?;
    let prior = db.channel_by_room(&room.id()).await?.unwrap().1.unwrap();
    let admins = prior.admins(None).unwrap();
    let next = admins.next().unwrap().roster(admins.roster.admins);
    let mut rules = prior.rules_for(&room.id(), None).unwrap();
    rules.roster = next.index;
    let carried = Carried {
        roster: incoming.sign_roster(&next),
        rules: Some(incoming.sign_policy(&rules)),
    };
    Box::pin(ownership(state, room, &bo, local, None, None, |v| {
        let authority = incoming
            .sign_owner_change(&OwnerChange {
                assignment: v.assignment,
                actor: candidate.clone(),
                authority: v.head,
                operation: Id::fresh(),
                change: Change::ContinueRoster {
                    next_roster: Digest(carried.roster.hash()),
                    carried_rules: carried.rules.as_ref().map(rules_hash),
                },
            })
            .unwrap();
        Action::ContinueRoster {
            link: Box::new(ContinueRoster {
                authority,
                next: carried,
            }),
        }
    }))
    .await?;
    let current = db.channel_by_room(&room.id()).await?.unwrap().1.unwrap();
    reviewer.history.push(draft);
    replace(db, &state.key_log, group, &mut bo).await?;
    Ok((bo, current, admission))
}

struct Activated {
    anchor: Anchor,
    room: RoomKey,
    first: Draft,
    verified: Arc<hermod_mls::coverage::Verified>,
}

// Exercise both the direct database fixtures for a disconnected
// follower and a separate run through the authenticated remote link.
struct Staging<'a> {
    link: &'a mut Link,
    source: Proof,
}

async fn restart(
    state: &AppState,
    (holder, removed, other, path): (
        Option<&Phone>,
        &hermod_proto::SignedDeviceList,
        &hermod_proto::SignedDeviceList,
        Option<Staging<'_>>,
    ),
    starter: &mut Phone,
    user: i64,
    room: &RoomKey,
    staff: &ChannelState,
    history: &[Draft],
) -> anyhow::Result<Activated> {
    let db = &state.db;
    let home = if holder.is_some() { NET } else { ORG };
    let (bound, _) = session(starter, room, home, &starter.slot)?;
    let keys = keys::published(db, now()).await?;
    let origin = keys[0].origin(ORG);
    let Some(Event::State { state: signed }) = state.group_state(user, &bound).await? else {
        panic!("missing removal")
    };
    let position = signed.open(&origin.key.key).unwrap().position;
    let ask = Request::RestartState {
        position: position.clone(),
    };
    let Some(Event::RestartState {
        state: frozen,
        place,
    }) = state.restart_state(user, &bound, &ask).await?
    else {
        panic!("missing member view")
    };
    let snapshot = frozen.open(&origin.key.key).unwrap();
    let old = history.last().unwrap();
    let occupied: Vec<_> = history.iter().map(|d| d.actor().clone()).collect();
    let prior = old.head().open(&old.actor().device_key).unwrap();
    let proposed = state.key_log.current_proposer().await?;
    let base = Base {
        at: &position,
        channel: &prior.channel,
        installed: Some(&proposed),
        occupied: &occupied,
        previous: Some((old.head(), &prior)),
    };
    let tree = read(state, user, &bound, &snapshot.tree).await?;
    let info = read(state, user, &bound, &snapshot.sealed_info).await?;
    let mut pages = Vec::new();
    for m in &snapshot.evidence {
        pages.push(read(state, user, &bound, m).await?);
    }
    let view = Frozen {
        origin: &origin,
        signed: &frozen,
        anchor: &prior,
        tree: &tree,
        sealed_info: &info,
        pages: &pages,
    };
    let recovery = Recovery {
        old_room: room,
        base: &base,
        frozen: &view,
    };
    let right = Right {
        place: &place.open(&origin.key.key).unwrap(),
        signed: &place,
        issuer: origin.key.key.as_slice().try_into()?,
        current: &starter.list,
    };
    if holder.is_some() {
        assert!(matches!(right.place.basis, Basis::Invitation { .. }));
    } else {
        assert!(matches!(right.place.basis, Basis::Owner { .. }));
    }
    let succession = holder.unwrap_or(starter).login.account != history[0].actor().account;
    let mut causes = Removed {
        lists: [removed, other, &starter.list],
        closure: succession.then_some(&origin),
        saw_closure: false,
    };
    let verified = Arc::new(recovery.verify(&starter.device, &mut causes)?);
    let (next, draft) =
        starter
            .device
            .start_over(&recovery, &right, &proposed, true, &mut causes)?;
    assert_eq!(causes.saw_closure, succession);
    let enrollment = starter.device.retained(draft.actor())?;
    let (fresh, proof) = session(starter, &next, home, &enrollment)?;
    let mut wire = if let Some(Staging { link, source }) = path {
        let Event::Challenge { challenge } = exchange(
            link,
            starter.conn,
            None,
            Request::Challenge { room: next.id() },
        )
        .await
        else {
            panic!("missing destination challenge")
        };
        let proof = enrollment.proof(&starter.device, ORG, &challenge, &starter.list)?;
        let live = Some(challenge.session);
        assert!(
            matches!(exchange(link,starter.conn,None,Request::Bind{proof:Box::new(proof.clone())}).await,
            Event::Bound{session,..} if Some(session)==live)
        );
        let stage = starter.device.stage_restart(&source, &proof, &draft)?;
        let Request::StageRestart { ref signed, .. } = stage else {
            unreachable!()
        };
        let expected = signed.digest();
        assert!(
            matches!(exchange(link,starter.conn,live,stage).await,Event::Received{request} if request==expected)
        );
        assert!(db.room_epoch(&next.id()).await?.is_none());
        assert!(db.room_followers(&next.id()).await?.is_empty());
        Some((link, proof))
    } else {
        None
    };
    let submission = draft.authorize(&starter.device, &proof).unwrap();
    let mut submit = async || -> anyhow::Result<Event> {
        if let Some((link, bound)) = &mut wire {
            let session = Some(bound.binding.challenge.session);
            for part in draft.parts() {
                assert!(matches!(
                    exchange(link, starter.conn, session, Request::Upload { part }).await,
                    Event::Received { .. }
                ));
            }
            let mutation = draft.authorize(&starter.device, bound).unwrap();
            return Ok(exchange(link, starter.conn, session, Request::Submit { mutation }).await);
        }
        for part in draft.parts() {
            assert!(matches!(
                db.stage_part(user, &fresh, part).await?,
                Some(Event::Received { .. })
            ));
        }
        Ok(state
            .restart_submit(user, &fresh, &submission, &next.auth_key())
            .await?
            .unwrap())
    };
    assert!(matches!(submit().await?, Event::WaitingForOwner { .. }));
    let owner = holder.unwrap_or(starter);
    let (holder, _) = session(owner, room, ORG, &owner.slot)?;
    let (name, _) = hermod_proto::split_address(&owner.login.account.address);
    let local = db.find_user(name).await?.unwrap().id;
    let Some(Event::RestartState { place: own, .. }) =
        state.restart_state(local, &holder, &ask).await?
    else {
        panic!("missing Owner view")
    };
    let Basis::Owner { assignment, .. } = own.open(&origin.key.key).unwrap().basis else {
        panic!("missing assignment")
    };
    let Some(Event::RestartReview {
        request,
        head,
        starter,
        ..
    }) = state
        .restart_state(local, &holder, &Request::RestartReview { position })
        .await?
    else {
        panic!("missing review")
    };
    let review = Review {
        assignment: &assignment,
        channel: staff,
        state: &snapshot,
        frozen: frozen.digest(),
        request: &request,
        next: &head,
        starter: &starter,
    };
    // Kim's opening precedes her MLS commit. Ana can verify it even
    // from a replacement phone. Bo joined later, so becoming Owner
    // must not give him the old label.
    use hermod_proto::restart::invitation::{Review as Action, Scope as Inquiry};
    let inquiry = |action| {
        let Basis::Invitation { proof } = right.place.basis else {
            unreachable!()
        };
        Inquiry {
            previous: snapshot.position.group.clone(),
            channel: prior.channel.clone(),
            attempt: draft.attempt().clone(),
            frozen: frozen.digest(),
            place: proof,
            review: action,
        }
    };
    let check_invitation = async |scope: Inquiry| -> anyhow::Result<()> {
        let ask = owner
            .device
            .request_restart_invitation(holder.binding(), scope.clone())?;
        let answer = state.restart_state(local, &holder, &ask.request()).await?;
        if succession {
            assert!(answer.is_none(), "a later Owner learned a prior invitation");
        } else {
            let event = answer.expect("original member can check Kim");
            assert!(!serde_json::to_string(&event)?.contains("Evening group"));
            let facts = ask.receive(&owner.device, holder.binding(), &scope, &keys, &event)?;
            assert_eq!(
                facts.note.ticket.as_ref().unwrap().label.as_deref(),
                Some("Evening group")
            );
            assert!(facts.matches(
                &scope,
                right.place,
                &room.id(),
                &owner.login.account.identity,
                now(),
                |_| false
            ));
        }
        Ok(())
    };
    let invited = matches!(right.place.basis, Basis::Invitation { .. });
    if invited {
        let scope = inquiry(Action::Approval {
            start: request.digest(),
        });
        let mut wrong = scope.clone();
        wrong.place.0[0] ^= 1;
        let bad = owner
            .device
            .request_restart_invitation(holder.binding(), wrong)?;
        assert!(
            state
                .restart_state(local, &holder, &bad.request())
                .await?
                .is_none()
        );
        Box::pin(check_invitation(scope)).await?;
    }
    let approval = owner
        .device
        .secret()
        .unwrap()
        .approve_restart(&review)
        .unwrap();
    assert!(matches!(
        state
            .restart_state(local, &holder, &Request::ApproveRestart { approval })
            .await?,
        Some(Event::Received { .. })
    ));
    let Event::Status { status } = submit().await? else {
        panic!("waiting after approval")
    };
    assert_eq!(status.outcome, Outcome::Accepted);
    let Some(Event::Restarted { receipt }) = state
        .restart_state(
            user,
            &fresh,
            &Request::RestartResult {
                attempt: status.attempt,
            },
        )
        .await?
    else {
        panic!("missing receipt")
    };
    if invited {
        Box::pin(check_invitation(inquiry(Action::Starter {
            receipt: receipt.digest(),
        })))
        .await?;
        let stale = owner.device.request_restart_invitation(
            holder.binding(),
            inquiry(Action::Approval {
                start: request.digest(),
            }),
        )?;
        assert!(
            state
                .restart_state(local, &holder, &stale.request())
                .await?
                .is_none()
        );
    }
    Ok(Activated {
        room: next,
        first: draft,
        verified,
        anchor: Anchor {
            previous: prior,
            receipt,
            pin: Some(staff.admins(None).unwrap().pin),
        },
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn kim_checks_anas_private_restart_across_two_servers_after_missing_activation()
-> anyhow::Result<()> {
    Box::pin(offline(Absence::Restart)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn kim_checks_a_private_succession_missed_by_the_offline_follower() -> anyhow::Result<()> {
    Box::pin(offline(Absence::Succession)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn kim_misses_the_join_and_checks_it_by_ordinary_replay_on_a_fresh_link() -> anyhow::Result<()>
{
    Box::pin(offline(Absence::Join)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn kim_misses_both_bos_join_and_the_restart_and_verifies_from_the_saved_head()
-> anyhow::Result<()> {
    Box::pin(offline(Absence::Both)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn kim_checks_the_later_grant_sender_through_a_returning_follower() -> anyhow::Result<()> {
    Box::pin(offline(Absence::Grant)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_starter_stages_and_submits_before_a_private_destination_exists()
-> anyhow::Result<()> {
    Box::pin(offline(Absence::Staging)).await
}

enum Absence {
    Staging,
    Grant,
    Both,
    Restart,
    Succession,
    Join,
}

async fn offline(absence: Absence) -> anyhow::Result<()> {
    let late = matches!(absence, Absence::Grant);
    let succession = !matches!(
        absence,
        Absence::Restart | Absence::Grant | Absence::Staging
    );
    let missed = matches!(absence, Absence::Join);
    let both = matches!(absence, Absence::Both);
    let mut checkpoint = None;

    let (here, there) = (place().await, place().await);
    let mut host = config(ORG, &here.base, &[(NET, &there.base)]);
    let mut home = config(NET, &there.base, &[(ORG, &here.base)]);
    host.federation.limits.new_peer_percent = 100;
    home.federation.limits.new_peer_percent = 100;
    let db = Db::open_in_memory().await?;
    let local = Db::open_in_memory().await?;
    let state = AppState::open(Arc::new(host.clone()), db.clone(), false).await?;
    let log = KeyLog::open(&local, &Arc::new(home.clone())).await?;
    let room = RoomKey::random();
    let group = Device::open(None).await?.fresh_group(&room, 1)?;
    let mut ana = Phone::registered(&db, &state.key_log, &group, 1, "ana", ORG).await?;
    let mut kim = Phone::new(&local, &log, &group, 2, "kim").await?;
    let (staff, draft) = Box::pin(create(&state, &room, &group, &mut ana)).await?;
    let who = &kim.login.account;
    let remote = -db
        .remote_member(&who.address, now(), || true)
        .await?
        .unwrap();
    assert!(
        db.record_remote_list(NET, who, &kim.list, Some((remote, &room.id())))
            .await?
    );
    let ticket = JoinTicket::random();
    let grant = ana.device.secret().unwrap().sign_ticket(
        &room.id(),
        &ana.login.account.address,
        (&ticket.hash(), &ticket.key()),
        &TicketTerms {
            label: Some("Evening group".into()),
            ..Default::default()
        },
        clock(),
    );
    let accepted = kim.device.secret().unwrap().sign_join_accept(
        &room.id(),
        &who.address,
        &ticket,
        0,
        false,
        clock(),
    );
    db.join_with_ticket(&room.id(), remote, &accepted, &grant, None, false)
        .await?;
    let saved = staff.admins(None).unwrap().pin;
    let mut history = vec![draft];
    let prior = staff.clone();
    let installed = state.key_log.current_proposer().await?;
    let mut bo;
    let removed;
    let mut delivery = None;
    let (owner, staff, mut prior_place) = if succession {
        let (own, at) = Box::pin(join(&state, &room, &mut kim, remote, &history)).await?;
        if both {
            let pin = kim.device.checkpoint(&room.id())?.unwrap();
            assert_eq!(pin.base().at, &at);
            assert_eq!(pin.base().previous.unwrap().0, own.head());
        }
        history.push(own);
        let reviewer = Reviewer {
            kim: (!missed && !both).then_some(&mut kim),
            user: remote,
            prior: &staff,
            history: &mut history,
            pin: &saved,
        };
        let (successor, continued, admitted) =
            Box::pin(succeed(&state, &room, &group, &mut ana, reviewer)).await?;
        if missed {
            history.pop();
        } else {
            let prior_device = replace(&local, &log, &group, &mut kim).await?;
            if both {
                // Only this prior store has the pre-outage MLS checkpoint.
                // Only the replacement is authorized for fresh requests.
                checkpoint = Some(Box::new(prior_device));
            }
            assert!(
                db.record_remote_list(
                    NET,
                    &kim.login.account,
                    &kim.list,
                    Some((remote, &room.id()))
                )
                .await?
            );
        }
        bo = successor;
        removed = ana.list.clone();
        (&mut bo, continued, (!missed && !both).then_some(admitted))
    } else {
        if late {
            let (own, _) = Box::pin(join(&state, &room, &mut kim, remote, &history)).await?;
            history.push(own);
            replace(&local, &log, &group, &mut kim).await?;
            assert!(
                db.record_remote_list(
                    NET,
                    &kim.login.account,
                    &kim.list,
                    Some((remote, &room.id()))
                )
                .await?
            );
        }
        replace(&db, &state.key_log, &group, &mut ana).await?;
        removed = ana.list.clone();
        (&mut ana, staff, None)
    };
    if matches!(absence, Absence::Staging) {
        let _org = serve_db(ORG, here, host, db.clone()).await;
        let net = serve_db(NET, there, home, local).await;
        let mut relay = link(&net, ORG).await;
        let source = kim.open(&mut relay, &room).await?;
        let stage = Staging {
            link: &mut relay,
            source,
        };
        let accepted = Box::pin(restart(
            &state,
            (Some(owner), &removed, &owner.list, Some(stage)),
            &mut kim,
            remote,
            &room,
            &staff,
            &history,
        ))
        .await?;
        assert_eq!(db.room_epoch(&accepted.room.id()).await?, Some(1));
        assert!(db.room_followers(&accepted.room.id()).await?.is_empty());
        return Ok(());
    }
    let anchor = if late {
        let phone = Box::pin(grants::invite(&state, &group, &room, owner)).await?;
        let user = db.find_user("ana").await?.unwrap().id;
        let activated = Box::pin(restart(
            &state,
            (None, &removed, &kim.list, None),
            owner,
            user,
            &room,
            &staff,
            &history,
        ))
        .await?;
        let anchor = activated.anchor.clone();
        delivery = Some(Box::pin(grants::later(&state, phone, activated)).await?);
        Some(anchor)
    } else if missed {
        None
    } else if both {
        let user = db.find_user("bo").await?.unwrap().id;
        let mut anchor = Box::pin(restart(
            &state,
            (None, &removed, &kim.list, None),
            owner,
            user,
            &room,
            &staff,
            &history,
        ))
        .await?
        .anchor;
        // Discard every post-outage head and grant learned by the fixture.
        history.pop();
        anchor.previous = history[1]
            .head()
            .open(&history[1].actor().device_key)
            .unwrap();
        anchor.pin = Some(saved.clone());
        Some(anchor)
    } else {
        Some(
            Box::pin(restart(
                &state,
                (Some(owner), &removed, &owner.list, None),
                &mut kim,
                remote,
                &room,
                &staff,
                &history,
            ))
            .await?
            .anchor,
        )
    };
    let keys = keys::published(&db, now()).await?;
    let answering = late.then_some(state);
    drop(log);
    // No follower cache or open room survives. Use a new device binding
    // and real federation discovery, request routing and event filtering.
    let _org = serve_db(ORG, here, host, db).await;
    let _net = serve_db(NET, there, home.clone(), local.clone()).await;
    let app = AppState::open(Arc::new(home), local, false).await?;
    let user = app.db.find_user("kim").await?.unwrap().id;
    let (tx, mut rx) = out_queue(app.config.send_budget, &app.send_budget);
    kim.conn = app.rooms.lock().connect(
        Sink::Device(tx),
        kim.login.account.address.clone(),
        user,
        Some(kim.login.device.clone()),
    );
    let Event::Challenge { challenge } = exchange_home(
        &app,
        &kim,
        &mut rx,
        None,
        Request::Challenge { room: room.id() },
    )
    .await?
    else {
        panic!("missing challenge")
    };
    let proof = kim.slot.proof(&kim.device, ORG, &challenge, &kim.list)?;
    let binding = proof.binding.clone();
    let bound = exchange_home(
        &app,
        &kim,
        &mut rx,
        None,
        Request::Bind {
            proof: Box::new(proof),
        },
    )
    .await?;
    assert!(matches!(bound,Event::Bound{session,..} if session==challenge.session));
    let Some(anchor) = anchor else {
        let returning = Returning {
            home: &app,
            kim: &mut kim,
            rx: &mut rx,
            binding: &binding,
        };
        let verified =
            Box::pin(returning.missed(&room, &history, &prior, &keys, &installed)).await?;
        assert_eq!(verified, staff);
        app.federation.as_ref().unwrap().left(kim.conn);
        app.rooms.lock().disconnect(kim.conn);
        return Ok(());
    };
    let accepted = anchor.receipt.open(&keys[0].key).unwrap();
    let lookup = Request::RestartFollow {
        channel: accepted.channel.clone(),
        previous: group.clone(),
    };
    let session = Some(challenge.session);
    let Event::Restarted { receipt } =
        exchange_home(&app, &kim, &mut rx, session, lookup.clone()).await?
    else {
        panic!("missing remote receipt")
    };
    assert_eq!(receipt, anchor.receipt);
    let mut anchor = anchor;
    if let Some(checkpoint) = checkpoint {
        assert!(prior_place.is_none());
        let returning = Returning {
            home: &app,
            kim: &mut kim,
            rx: &mut rx,
            binding: &binding,
        };
        let (head, place) = Box::pin(returning.retired(
            Saved {
                room: &room,
                history: &history,
                staff: &prior,
                installed: &installed,
                checkpoint,
            },
            &keys,
            &receipt,
        ))
        .await?;
        anchor.previous = head;
        prior_place = Some(place);
    }
    let pin = if let Some(known) = prior_place {
        let conflicting = kim.device.request_succession(
            &binding,
            accepted.channel.clone(),
            group.clone(),
            saved.clone(),
            Some(receipt.digest()),
        )?;
        let before = exchange_home(&app, &kim, &mut rx, session, conflicting.request()).await?;
        assert!(matches!(before, Event::Succession { .. }));
        let mut conflict_checked = false;
        assert!(
            conflicting
                .verify(&kim.device, &binding, &before, &keys, |_| {
                    conflict_checked = true;
                    let mut conflict = known.clone();
                    conflict.grant = Grant::Ended;
                    Some(conflict)
                })
                .is_none()
        );
        assert!(conflict_checked);
        let pending = kim.device.request_succession(
            &binding,
            accepted.channel.clone(),
            group,
            saved,
            Some(receipt.digest()),
        )?;
        let answer = exchange_home(&app, &kim, &mut rx, session, pending.request()).await?;
        assert!(matches!(answer, Event::Succession { .. }));
        let recovered = pending
            .verify(&kim.device, &binding, &answer, &keys, |_| {
                Some(known.clone())
            })
            .expect("signed continuation after succession");
        assert_eq!(recovered, staff);
        recovered.admins(None).unwrap().pin
    } else {
        saved
    };
    let anchor = Anchor {
        pin: Some(pin),
        ..anchor
    };
    // A different trusted head of the same creation, generation and
    // room still locates the same genuine host proof. The follower
    // must drop it. The next ordered receipt is the delivery barrier.
    let mut conflict = anchor.clone();
    conflict.previous.context.0[0] ^= 1;
    let wrong = Request::RestartProof {
        attempt: accepted.attempt.clone(),
        anchor: Box::new(conflict),
    };
    send_home(&app, &kim, session, wrong).await?;
    assert!(
        matches!(exchange_home(&app,&kim,&mut rx,session,lookup).await?,
        Event::Restarted{receipt:again} if again==receipt)
    );
    let ask = Request::RestartProof {
        attempt: accepted.attempt.clone(),
        anchor: Box::new(anchor.clone()),
    };
    let Event::RestartProof { headers, recipient } =
        exchange_home(&app, &kim, &mut rx, session, ask).await?
    else {
        panic!("missing remote proof")
    };
    assert_eq!(
        recipient.open(&keys[0].key).unwrap().account,
        kim.login.account
    );
    assert!(anchor.verify(ORG, &accepted.attempt, &headers, &keys, now()));
    assert_eq!(headers.control.as_ref().unwrap().previous, staff);
    if let Some(delivery) = delivery {
        let returning = Returning {
            home: &app,
            kim: &mut kim,
            rx: &mut rx,
            binding: &binding,
        };
        let prior = grants::Prior {
            room: &room,
            history: &history,
            installed: &installed,
            removed: &removed,
            keys: &keys,
            anchor: &anchor,
        };
        Box::pin(delivery.verify(
            answering.as_ref().unwrap(),
            returning,
            prior,
            &headers,
            &recipient,
        ))
        .await?;
    }
    app.federation.as_ref().unwrap().left(kim.conn);
    app.rooms.lock().disconnect(kim.conn);
    Ok(())
}

/// Kim has only the two heads that predate Bo's admission and her own
/// pinned roster. Fetch the commit and the ordinary room-sealed copies
/// over the link that missed the join, offer, acceptance and closure.
struct Returning<'a> {
    home: &'a AppState,
    kim: &'a mut Phone,
    rx: &'a mut OutRx,
    binding: &'a hermod_proto::binding::Binding,
}

impl Returning<'_> {
    async fn ask(&mut self, request: Request) -> anyhow::Result<Event> {
        exchange_home(
            self.home,
            self.kim,
            self.rx,
            Some(self.binding.challenge.session),
            request,
        )
        .await
    }

    async fn read(&mut self, manifest: Manifest) -> anyhow::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for index in 0..manifest.count {
            let Event::Part { part } = self
                .ask(Request::Fetch {
                    manifest: manifest.clone(),
                    index,
                })
                .await?
            else {
                panic!("missing replay part")
            };
            assert_eq!(manifest, part.manifest);
            assert_eq!(part.index, index);
            bytes.extend(part.bytes);
        }
        assert!(manifest.matches(&bytes));
        Ok(bytes)
    }

    async fn missed(
        mut self,
        room: &RoomKey,
        old: &[Draft],
        prior: &ChannelState,
        keys: &[hermod_proto::federation::ServerKey],
        installed: &hermod_proto::keylog::Proposer,
    ) -> anyhow::Result<ChannelState> {
        use hermod_proto::proposed::ReplayEvidence;
        let pin = prior.admins(None).unwrap().pin;
        let last = old.last().unwrap();
        let previous = last.head().open(&last.actor().device_key).unwrap();
        let channel = &previous.channel;
        let binding = self.binding;
        let attempt = |phone: &Phone| {
            phone.device.request_succession(
                binding,
                channel.clone(),
                previous.attempt.group.clone(),
                pin.clone(),
                None,
            )
        };
        let pending = attempt(self.kim)?;
        let reply = self.ask(pending.request()).await?;
        assert!(matches!(reply, Event::Succession { .. }));
        let mut asked = false;
        assert!(
            pending
                .verify(&self.kim.device, self.binding, &reply, keys, |_| {
                    asked = true;
                    None
                })
                .is_none()
        );
        assert!(asked);
        // A succession lookup is also allowed after retirement. Ordinary
        // group replay requires opening the still-live room with its key.
        let user = self.home.db.find_user("kim").await?.unwrap().id;
        let at = clock();
        let open = RoomRequest::Open {
            room: room.id(),
            hub: Some(ORG.into()),
            at: Some(at),
            auth_key: room.auth_key(),
            proof: room.prove_remote(&[7; 32], ORG, &self.kim.login.account.address, at),
            watch: None,
            accept: None,
            keep: None,
        };
        assert!(
            crate::federation::follow::route(self.home, self.kim.conn, user, &[7; 32], open)
                .await
                .is_none()
        );
        let Some(Outbound::Text(bytes)) =
            tokio::time::timeout(Duration::from_secs(25), self.rx.recv()).await?
        else {
            panic!("missing open reply")
        };
        assert!(
            matches!(serde_json::from_str::<ServerMessage>(&bytes)?,ServerMessage::Room{event:RoomEvent::Opened{room:id,..}} if id==room.id())
        );
        let Event::State { state } = self.ask(Request::State { room: room.id() }).await? else {
            panic!("missing state")
        };
        let at = state.open(&keys[0].key).unwrap().position;
        let Event::Snapshot {
            snapshot,
            head: current,
            ..
        } = self
            .ask(Request::Snapshot {
                position: at.clone(),
            })
            .await?
        else {
            panic!("missing snapshot")
        };
        let Event::Commit { record, head } = self
            .ask(Request::Replay {
                position: at.clone(),
                snapshot,
                after: previous.epoch,
            })
            .await?
        else {
            panic!("missing ordinary replay")
        };
        assert_eq!(current, head);
        let side: ReplayEvidence = serde_json::from_slice(
            &self
                .read(record.fetch(Object::ReplayEvidence).unwrap())
                .await?,
        )?;
        let commit = self.read(record.fetch(Object::Commit).unwrap()).await?;
        let copy = self.read(record.fetch(Object::SealedJoin).unwrap()).await?;
        let a = &record.commit.attempt;
        assert_eq!(a.group, previous.attempt.group);
        assert_eq!(a.base, previous.epoch);
        let before = Position {
            group: a.group.clone(),
            epoch: a.base,
            revision: a.revision,
            control_revision: a.control_revision,
        };
        let mut occupied: Vec<_> = old.iter().map(|d| d.actor().clone()).collect();
        let base = Base {
            channel,
            at: &before,
            previous: Some((last.head(), &previous)),
            installed: Some(installed),
            occupied: &occupied,
        };
        let change = hermod_e2ee::replay::Delivery {
            attempt: a,
            actor: &side.actor,
            head: &head,
            wire: &commit,
            sealed_join: Some(&copy),
            proposals: &side.proposals,
            replacement: side.successor.as_ref(),
        };
        assert_eq!(
            self.kim
                .device
                .receive_change(room, &base, &change, |_, _| unreachable!())?,
            hermod_e2ee::Applied::Merged
        );
        let Event::Evidence { manifest } = self
            .ask(Request::AdmissionProof {
                position: at.clone(),
                snapshot,
                leaf: side.actor.leaf,
            })
            .await?
        else {
            panic!("missing ordinary admission")
        };
        let proof = serde_json::from_slice(&self.read(manifest).await?)?;
        occupied.push(side.actor.clone());
        let joined = head.open(&side.actor.device_key).unwrap();
        let base = Base {
            channel,
            at: &at,
            previous: Some((&head, &joined)),
            installed: Some(installed),
            occupied: &occupied,
        };
        let issuer = &old[0].actor().account;
        let admins = prior.admins_at(Some(&pin), ORG, true).unwrap();
        let (member, digest) = room
            .invited_member(&base, &side.actor, &proof, |n| {
                let owner = admins.roster.admin(&issuer.identity)?;
                (owner.level == Level::Owner && n.ticket.as_ref()?.by == owner.address)
                    .then_some((old[0].attempt().group.room.as_str(), issuer.identity))
            })
            .unwrap();
        let evidence = SavedPlace::new(
            member,
            issuer.clone(),
            digest,
            a.control_revision,
            None,
            Grant::Unobserved,
        );
        let lookup = attempt(self.kim)?;
        let answer = self.ask(lookup.request()).await?;
        Ok(lookup
            .verify(&self.kim.device, self.binding, &answer, keys, |_| {
                Some(evidence.clone())
            })
            .expect("continuation from replayed join"))
    }
}

struct Saved<'a> {
    room: &'a RoomKey,
    history: &'a [Draft],
    staff: &'a ChannelState,
    installed: &'a hermod_proto::keylog::Proposer,
    checkpoint: Box<Device>,
}

impl Returning<'_> {
    async fn retired(
        mut self,
        prior: Saved<'_>,
        keys: &[hermod_proto::federation::ServerKey],
        receipt: &hermod_proto::record::Signed<hermod_proto::restart::Restarted>,
    ) -> anyhow::Result<(hermod_proto::restart::Head, SavedPlace)> {
        use hermod_e2ee::handshake::Connection;
        let Saved {
            room,
            history,
            staff,
            installed,
            mut checkpoint,
        } = prior;
        assert_eq!(history.len(), 2);
        let last = history.last().unwrap();
        let known = last.head().open(&last.actor().device_key).unwrap();
        let pin = staff.admins(None).unwrap().pin;
        let admins = staff.admins_at(Some(&pin), ORG, true).unwrap();
        let owner = &history[0].actor().account;
        assert_ne!(checkpoint.id(), self.kim.device.id());
        let mut replay = checkpoint.replay_retired(room, receipt, keys)?;
        assert_eq!(replay.base().previous.unwrap().0, last.head());
        assert_eq!(replay.base().installed, Some(installed));
        assert!(!checkpoint.is_ready(&room.id()));
        assert!(!replay.complete());
        let mut proof = None;
        while !replay.complete() {
            let pending = replay.request(&self.kim.device, self.binding)?;
            let event = self.ask(pending.request()).await?;
            let link = Connection {
                room,
                device: &self.kim.device,
                binding: self.binding,
                keys,
            };
            replay = replay.receive(link, pending, &event, |_, side, join| {
                assert_eq!(side.installed.as_ref(), Some(installed));
                assert!(side.proposals.is_empty());
                proof = join.cloned();
                proof.is_some()
            })?;
        }
        let proof = proof.unwrap();
        let current = replay.base();
        let (_, head) = current.previous.unwrap();
        assert_eq!(head.epoch, known.epoch + 1);
        let (member, digest) = room
            .invited_member(&current, &head.actor, &proof, |n| {
                let signer = admins.roster.admin(&owner.identity)?;
                (signer.level == Level::Owner && n.ticket.as_ref()?.by == signer.address)
                    .then_some((known.attempt.group.room.as_str(), owner.identity))
            })
            .unwrap();
        Ok((
            head.clone(),
            SavedPlace::new(
                member,
                owner.clone(),
                digest,
                head.attempt.control_revision,
                None,
                Grant::Unobserved,
            ),
        ))
    }
}
