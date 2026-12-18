//! A home offline throughout activation receives the minimum signed
//! control evidence over a fresh link, without opening the former room.
use super::*;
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
    moderation::{Admin, ChannelState, Level, NextRoster, Policy},
    objects::Manifest,
    proposed::Evidence,
    restart::{Basis, RestartPage, approval::Review, replay::Anchor},
};

fn session(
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

struct Removed<'a>(&'a hermod_proto::SignedDeviceList);
impl Coverage for Removed<'_> {
    fn admission_proofs(&mut self, p: &RestartPage) -> bool {
        p.supporting.is_empty() && p.admissions.is_empty()
    }
    fn supported(&mut self, a: &Admission, e: &Evidence) -> bool {
        e.source.covers_delisting(a, self.0)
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

async fn replace(state: &AppState, group: &Group, ana: &mut Phone) -> anyhow::Result<()> {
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
    let user = state.db.find_user("ana").await?.unwrap().id;
    assert!(state.db.set_device_list(user, 2, &ana.list, 0, &[]).await?);
    ana.slot = new.enroll(who, group)?;
    ana.login.device = new.id().into();
    ana.device = new;
    Ok(())
}

async fn restart(
    state: &AppState,
    ana: &Phone,
    kim: &mut Phone,
    user: i64,
    room: &RoomKey,
    staff: &ChannelState,
    old: &Draft,
) -> anyhow::Result<Anchor> {
    let db = &state.db;
    let (bound, _) = session(kim, room, NET, &kim.slot)?;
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
    let prior = old.head().open(&old.actor().device_key).unwrap();
    let proposed = state.key_log.current_proposer().await?;
    let base = Base {
        at: &position,
        channel: &prior.channel,
        installed: Some(&proposed),
        occupied: std::slice::from_ref(old.actor()),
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
        current: &kim.list,
    };
    assert!(matches!(right.place.basis, Basis::Invitation { .. }));
    let (next, draft) =
        kim.device
            .start_over(&recovery, &right, &proposed, true, &mut Removed(&ana.list))?;
    let enrollment = kim.device.retained(draft.actor())?;
    let (fresh, proof) = session(kim, &next, NET, &enrollment)?;
    let submission = draft.authorize(&kim.device, &proof).unwrap();
    let submit = async || -> anyhow::Result<Event> {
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
    let (holder, _) = session(ana, room, ORG, &ana.slot)?;
    let local = db.find_user("ana").await?.unwrap().id;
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
    let approval = ana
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
    Ok(Anchor {
        previous: prior,
        receipt,
        pin: Some(staff.admins(None).unwrap().pin),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn kim_checks_anas_private_restart_across_two_servers_after_missing_activation()
-> anyhow::Result<()> {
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
        &TicketTerms::default(),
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
    replace(&state, &group, &mut ana).await?;
    let anchor = Box::pin(restart(
        &state, &ana, &mut kim, remote, &room, &staff, &draft,
    ))
    .await?;
    let keys = keys::published(&db, now()).await?;
    let accepted = anchor.receipt.open(&keys[0].key).unwrap();
    drop(state);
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
    let lookup = Request::RestartFollow {
        channel: accepted.channel,
        previous: group,
    };
    let session = Some(challenge.session);
    let Event::Restarted { receipt } =
        exchange_home(&app, &kim, &mut rx, session, lookup.clone()).await?
    else {
        panic!("missing remote receipt")
    };
    assert_eq!(receipt, anchor.receipt);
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
    assert_eq!(headers.control.unwrap().previous, staff);
    app.federation.as_ref().unwrap().left(kim.conn);
    app.rooms.lock().disconnect(kim.conn);
    Ok(())
}
