use super::*;
mod rotation;

use hermod_proto::control::succession::replay::{Evidence as SavedPlace, Grant};

// Pin the signed admission before closure independently of every reply.
async fn saved_place(
    s: &Started,
    pin: &hermod_proto::moderation::RosterPin,
) -> anyhow::Result<SavedPlace> {
    let join = s.successor.as_ref().unwrap();
    let leaf = join.actor();
    let db = &s.server.db;
    let live = live::Live::load(&mut *db.pool.acquire().await?, &s.room.id())
        .await?
        .unwrap();
    let proof = db
        .read_join(s.kim.user, &s.kim.session, &live.at, leaf.leaf)
        .await?;
    let previous = s.start.head().open(&s.start.actor().device_key).unwrap();
    assert_eq!(live.head.previous, Some(s.start.head().digest()));
    assert_eq!(live.head.epoch, previous.epoch + 1);
    let occupied = [s.start.actor().clone(), leaf.clone()];
    let base = Base {
        channel: &s.channel,
        at: &live.at,
        occupied: &occupied,
        previous: Some((&live.signed, &live.head)),
        installed: Some(&s.key),
    };
    let reviewed = s.staff.admins_at(Some(pin), HOST, true).unwrap();
    let owner = s.start.actor().account.clone();
    let (member, place) = s
        .room
        .invited_member(&base, leaf, &proof, |note| {
            let signer = reviewed.roster.admin(&owner.identity)?;
            (signer.level == Level::Owner && signer.address == note.ticket.as_ref()?.by)
                .then_some((s.start.attempt().group.room.as_str(), owner.identity))
        })
        .unwrap();
    Ok(SavedPlace::new(
        member,
        owner,
        place,
        live.head.attempt.control_revision,
        None,
        Grant::Unobserved,
    ))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_successor_links_a_new_identity_before_continuing_the_roster() -> anyhow::Result<()> {
    let mut s = channel_room("bo", true, true).await?;
    let mut member = Box::pin(invite_successor(&mut s)).await?;
    let server = &s.server;
    let db = &server.db;
    let old_pin = s.staff.admins(None).unwrap().pin;
    let ana = Member::new(db, &s.at.group, "ana").await?;
    crate::db::ownership::tests::restart_member(
        db.clone(),
        s.room.id(),
        (s.kim.user, s.kim.secret.clone()),
        (
            ana.user,
            ana.secret.clone(),
            ana.session.binding().challenge.account.clone(),
        ),
        false,
    )
    .await?;
    let saved = saved_place(&s, &old_pin).await?;
    let phone = replace(server, &s.kim, &s.at.group).await?;
    let one = prepare(&s, &mut member).await?;
    assert!(matches!(
        one.send(server, member.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    db.operator_closure(phone.user, &server.config).await?;
    let next = Box::pin(crate::db::identity::tests::replace(
        server,
        "bo",
        Some(&member.secret),
    ))
    .await?;
    let current = db.channel_by_room(&s.room.id()).await?.unwrap().1.unwrap();
    assert!(current.inheritance.is_none());
    let owner = current
        .admins(None)
        .unwrap()
        .roster
        .admins
        .into_iter()
        .find(|a| a.level == hermod_proto::moderation::Level::Owner)
        .unwrap();
    assert_eq!(owner.key, next.identity_key());
    let binding = ana.session.binding();
    let pending = ana.device.request_succession(
        binding,
        s.channel.clone(),
        s.at.group.clone(),
        old_pin,
        None,
    )?;
    let Some(response) = server
        .restart_state(ana.user, &ana.session, &pending.request())
        .await?
    else {
        panic!("missing linked continuation")
    };
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let verified = pending
        .verify(&ana.device, binding, &response, &keys, |_| {
            Some(saved.clone())
        })
        .unwrap();
    assert_eq!(verified, current);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_member_pinned_before_the_succession() -> anyhow::Result<()> {
    let mut s = channel_room("bo", true, true).await?;
    let before = live::Live::load(&mut *s.server.db.pool.acquire().await?, &s.room.id())
        .await?
        .unwrap();
    let mut member = Box::pin(invite_successor(&mut s)).await?;
    let server = &s.server;
    let db = &server.db;
    let old_pin = s.staff.admins(None).unwrap().pin;
    let ana = Member::new(db, &s.at.group, "ana").await?;
    crate::db::ownership::tests::restart_member(
        db.clone(),
        s.room.id(),
        (s.kim.user, s.kim.secret.clone()),
        (
            ana.user,
            ana.secret.clone(),
            ana.session.binding().challenge.account.clone(),
        ),
        false,
    )
    .await?;
    let saved = saved_place(&s, &old_pin).await?;
    let phone = replace(server, &s.kim, &s.at.group).await?;
    let last = db.device_list(phone.user).await?.unwrap();
    let one = prepare(&s, &mut member).await?;
    assert!(matches!(
        one.send(server, member.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    db.operator_closure(phone.user, &server.config).await?;
    let current = crate::db::ownership::tests::continue_after_closure(
        db,
        &s.room.id(),
        &member.session.binding().challenge.account,
        &member.secret,
    )
    .await?;
    let new_pin = current.admins(None).unwrap().pin;
    assert!(current.admins(Some(&old_pin)).is_none());
    let mut concatenated = s.staff.clone();
    assert!(!concatenated.extend(current.rosters[0].clone()));
    let fresh = with_directory(&s, &mut member, &last).await?;
    assert!(matches!(
        fresh.send(server, member.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    fresh.approve(server, &current, &member).await?;
    assert!(
        matches!(fresh.send(server,member.user).await?,Some(Event::Status{status}) if status.outcome==Outcome::Accepted)
    );
    let ask = Request::RestartFollow {
        channel: s.channel.clone(),
        previous: s.at.group.clone(),
    };
    let Some(Event::Restarted { receipt }) =
        server.restart_state(ana.user, &ana.session, &ask).await?
    else {
        panic!("missing receipt for established member")
    };
    Box::pin(prior_readers(&s, before, [&member, &ana], &receipt)).await?;
    let joined = s.successor.as_ref().unwrap();
    let prior = joined.head().open(&joined.actor().device_key).unwrap();
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let attempt = receipt.open(&keys[0].key).unwrap().attempt;
    let expected = hermod_proto::restart::replay::Anchor {
        previous: prior,
        receipt: receipt.clone(),
        pin: Some(old_pin.clone()),
    };
    let first = Request::RestartProof {
        attempt: attempt.clone(),
        anchor: Box::new(expected.clone()),
    };
    assert!(
        server
            .restart_state(ana.user, &ana.session, &first)
            .await?
            .is_none()
    );
    let binding = ana.session.binding();
    let recover = |proof| {
        ana.device.request_succession(
            binding,
            s.channel.clone(),
            s.at.group.clone(),
            old_pin.clone(),
            proof,
        )
    };
    let wrong = recover(Some(one.signed.digest()))?;
    assert!(
        server
            .restart_state(ana.user, &ana.session, &wrong.request())
            .await?
            .is_none()
    );
    let pending = recover(Some(receipt.digest()))?;
    let query = pending.request();
    assert!(
        server
            .restart_state(member.user, &member.session, &query)
            .await?
            .is_none()
    );
    let Some(answer) = server.restart_state(ana.user, &ana.session, &query).await? else {
        panic!("missing succession link")
    };
    assert!(matches!(answer, Event::Succession { .. }));
    // A lost answer can be requested again, with no new authority.
    assert!(referred_to_only_by_ciphertext(&answer)?);
    let retry = recover(Some(receipt.digest()))?;
    assert!(
        retry
            .verify(&ana.device, binding, &answer, &keys, |_| Some(
                saved.clone()
            ))
            .is_none()
    );
    let revoked = recover(Some(receipt.digest()))?;
    let other = server
        .restart_state(ana.user, &ana.session, &revoked.request())
        .await?
        .unwrap();
    assert!(
        revoked
            .verify(&ana.device, binding, &other, &keys, |_| {
                let mut conflict = saved.clone();
                conflict.grant = Grant::Ended;
                Some(conflict)
            })
            .is_none()
    );
    let chain = pending
        .verify(&ana.device, binding, &answer, &keys, |_| {
            Some(saved.clone())
        })
        .expect("verified succession");
    let pin = chain.admins(None).unwrap().pin;
    assert_eq!(pin, new_pin);
    let anchor = hermod_proto::restart::replay::Anchor {
        pin: Some(pin),
        ..expected
    };
    let ask = Request::RestartProof {
        attempt: attempt.clone(),
        anchor: Box::new(anchor.clone()),
    };
    let Some(Event::RestartProof { headers, .. }) =
        server.restart_state(ana.user, &ana.session, &ask).await?
    else {
        panic!("missing proof after verified continuation")
    };
    assert!(anchor.verify(HOST, &attempt, &headers, &keys, crate::history::now()));
    retention_limits(db, &attempt.group.room).await?;
    sqlx::query("DELETE FROM restart_headers")
        .execute(&db.pool)
        .await?;
    assert_eq!(sqlx::query_as::<_,(i64,i64)>("SELECT (SELECT count(*) FROM retired_handshakes),(SELECT count(*) FROM retired_readers)").fetch_one(&db.pool).await?,(0,0));
    assert!(
        server
            .restart_state(ana.user, &ana.session, &query)
            .await?
            .is_none()
    );
    Ok(())
}

// A receipt and the entire earlier public checkpoint still don't make
// a later entrant, or someone with an invitation only, a prior reader.
async fn prior_readers(
    s: &Started,
    before: live::Live,
    members: [&Member; 2],
    receipt: &hermod_proto::record::Signed<hermod_proto::restart::Restarted>,
) -> anyhow::Result<()> {
    let db = &s.server.db;
    let base = Base {
        at: &before.at,
        channel: &s.channel,
        occupied: &before.places,
        previous: Some((&before.signed, &before.head)),
        installed: Some(&s.key),
    };
    let time = crate::history::now();
    let keys = crate::federation::keys::published(db, time).await?;
    let replay = hermod_e2ee::handshake::Replay::begin(
        &s.room,
        &base,
        Snapshot {
            info: s.start.object(Object::SealedInfo).unwrap(),
            tree: &before.observer.tree()?,
        },
        receipt,
        &keys,
        time,
    )?;
    assert!(!replay.complete());
    for member in members {
        let pending = replay.request(&member.device, member.session.binding())?;
        assert!(
            s.server
                .restart_state(member.user, &member.session, &pending.request())
                .await?
                .is_none()
        );
    }
    Ok(())
}

async fn retention_limits(db: &Db, room: &str) -> anyhow::Result<()> {
    use hermod_proto::objects::{REPLAY_COMMITS, REPLAY_DAYS};
    let accepted =
        sqlx::query_scalar::<_, i64>("SELECT accepted FROM retired_handshakes WHERE room=?")
            .bind(room)
            .fetch_one(&db.pool)
            .await?;
    let end = accepted + i64::try_from(REPLAY_DAYS)? * 86400;
    let count = i64::try_from(REPLAY_COMMITS)?;
    for (epoch, time) in [(1, end), (count, accepted)] {
        let mut tx = db.pool.begin().await?;
        for (e, t, wanted) in [(count - 1, end - 1, 1), (epoch, time, 0)] {
            crate::db::groups::replay::prune(&mut tx, room, e, t).await?;
            let counts=sqlx::query_as::<_,(i64,i64)>("SELECT (SELECT count(*) FROM retired_handshakes),(SELECT count(*) FROM retired_readers)").fetch_one(&mut *tx).await?;
            assert_eq!(counts, (wanted, wanted));
        }
        tx.rollback().await?;
    }
    Ok(())
}

fn referred_to_only_by_ciphertext(answer: &Event) -> anyhow::Result<bool> {
    let json = serde_json::to_value(answer)?;
    Ok(json.as_object().is_some_and(|obj| {
        obj.len() == 3
            && obj.contains_key("event")
            && obj.contains_key("ciphertext")
            && obj.contains_key("delivery")
    }))
}
use hermod_proto::{objects::Manifest, restart::RestartState};

fn refusal(event: &Option<Event>) -> Option<&Reason> {
    if let Some(Event::Refused { reason, .. }) = event {
        Some(reason)
    } else {
        None
    }
}

struct Delisted<'a>(
    &'a hermod_proto::keys::SignedDeviceList,
    &'a hermod_proto::control::Origin<'a>,
    Option<&'a hermod_proto::keys::SignedDeviceList>,
);
impl hermod_mls::coverage::Review for Delisted<'_> {
    fn admission_proofs(&mut self, p: &hermod_proto::restart::RestartPage) -> bool {
        p.admissions.is_empty() && p.supporting.is_empty()
    }
    fn supported(&mut self, p: &Admission, e: &hermod_proto::proposed::Evidence) -> bool {
        e.source.covers_delisting(p, self.0)
            || self.2.is_some_and(|l| e.source.covers_delisting(p, l))
            || e.source.covers_retirement(p, self.1, crate::history::now())
            || e.source.covers_closure(p, self.1, crate::history::now())
    }
}

struct Prepared {
    proof: Proof,
    verified: hermod_mls::coverage::Verified,
    draft: Draft,
    room: RoomKey,
    session: Session,
    mutation: Mutation,
    signed: Signed<RestartState>,
    state: RestartState,
}

impl Prepared {
    async fn send(&self, server: &AppState, user: i64) -> anyhow::Result<Option<Event>> {
        for part in self.draft.parts() {
            assert!(matches!(
                server.db.stage_part(user, &self.session, part).await?,
                Some(Event::Received { .. })
            ));
        }
        server
            .restart_submit(user, &self.session, &self.mutation, &self.room.auth_key())
            .await
    }
    async fn approve(
        &self,
        server: &AppState,
        staff: &ChannelState,
        owner: &Member,
    ) -> anyhow::Result<hermod_proto::restart::approval::Approval> {
        let ask = Request::RestartReview {
            position: self.state.position.clone(),
        };
        let Some(Event::RestartReview {
            request,
            head,
            starter,
            ..
        }) = server
            .restart_state(owner.user, &owner.session, &ask)
            .await?
        else {
            panic!("missing Owner review")
        };
        assert_eq!(&head, self.draft.head());
        let holding =
            sqlx::query_scalar::<_, Vec<u8>>("SELECT holding FROM channel_owners WHERE active")
                .fetch_one(&server.db.pool)
                .await?;
        let assignment = hermod_proto::control::Assignment {
            owner: owner.session.binding().challenge.account.clone(),
            holding: Id(holding.as_slice().try_into()?),
        };
        let review = hermod_proto::restart::approval::Review {
            state: &self.state,
            channel: staff,
            assignment: &assignment,
            frozen: self.signed.digest(),
            request: &request,
            next: &head,
            starter: &starter,
        };
        let approval = owner.secret.approve_restart(&review).unwrap();
        let mut wrong = approval.clone();
        wrong.rules = None;
        assert!(
            server
                .restart_state(
                    owner.user,
                    &owner.session,
                    &Request::ApproveRestart { approval: wrong }
                )
                .await?
                .is_none()
        );
        let ask = Request::ApproveRestart {
            approval: approval.clone(),
        };
        for _ in 0..2 {
            assert!(
                matches!(server.restart_state(owner.user,&owner.session,&ask).await?,Some(Event::Received{request}) if request==approval.decision.digest())
            );
        }
        Ok(approval)
    }
}

async fn prepare(started: &Started, starter: &mut Member) -> anyhow::Result<Prepared> {
    let list = started
        .server
        .db
        .device_list(started.kim.user)
        .await?
        .unwrap();
    with_directory(started, starter, &list).await
}

async fn with_directory(
    started: &Started,
    starter: &mut Member,
    changed: &hermod_proto::keys::SignedDeviceList,
) -> anyhow::Result<Prepared> {
    use hermod_e2ee::round::restart::{Recovery, Right};
    use hermod_mls::coverage::Frozen;
    let Started {
        server,
        room,
        channel,
        start,
        key,
        ..
    } = started;
    let (signed, state, proof) = freeze(server, starter).await?;
    let tree = read(server, starter, &state.tree).await?;
    let info = read(server, starter, &state.sealed_info).await?;
    let pages = vec![read(server, starter, &state.evidence[0]).await?];
    let keys = crate::federation::keys::published(&server.db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    let mut occupied = vec![start.actor().clone()];
    if let Some(join) = &started.successor {
        occupied.push(join.actor().clone());
    }
    let start = started.successor.as_ref().unwrap_or(start);
    let anchor = start.head().open(&start.actor().device_key).unwrap();
    let logged = rotation::inspect(server, key).await?;
    let base = Base {
        channel,
        at: &state.position,
        installed: Some(logged.status_of(key).unwrap()),
        occupied: &occupied,
        previous: Some((start.head(), &anchor)),
    };
    let frozen = Frozen {
        origin: &origin,
        signed: &signed,
        anchor: &anchor,
        tree: &tree,
        sealed_info: &info,
        pages: &pages,
    };
    let recovery = Recovery {
        old_room: room,
        base: &base,
        frozen: &frozen,
    };
    let list = server.db.device_list(starter.user).await?.unwrap();
    let place = proof.open(&origin.key.key).unwrap();
    let right = Right {
        place: &place,
        signed: &proof,
        issuer: origin.key.key.as_slice().try_into()?,
        current: &list,
    };
    let verified = recovery.verify(
        &starter.device,
        &mut Delisted(changed, &origin, Some(&list)),
    )?;
    let (room, draft) = starter.device.start_over(
        &recovery,
        &right,
        logged.active().unwrap(),
        state.authority.private,
        &mut Delisted(changed, &origin, Some(&list)),
    )?;
    let slot = starter.device.retained(draft.actor())?;
    let time = crate::history::now();
    let pending = Pending::issue(
        HOST.into(),
        HOST.into(),
        place.account,
        room.id(),
        Id::fresh(),
        time,
    )
    .unwrap();
    let proof = slot.proof(&starter.device, HOST, pending.challenge(), &list)?;
    let session = pending.accept(proof.clone(), &list, time).unwrap();
    let mutation = draft.authorize(&starter.device, &proof).unwrap();
    Ok(Prepared {
        proof,
        verified,
        draft,
        room,
        session,
        mutation,
        signed,
        state,
    })
}

async fn invite_successor(s: &mut Started) -> anyhow::Result<Member> {
    add_place(s, false).await?;
    let (join, at) = Box::pin(owners::join(&s.server, &s.room, &mut s.bo, &s.key)).await?;
    let prior = s.start.head().open(&s.start.actor().device_key).unwrap();
    let before = Base {
        at: &s.at,
        channel: &s.channel,
        previous: Some((s.start.head(), &prior)),
        installed: Some(&s.key),
        occupied: std::slice::from_ref(s.start.actor()),
    };
    assert_eq!(
        s.kim.device.receive_change(
            &s.room,
            &before,
            &delivery(&join, &[]),
            |_, _| unreachable!()
        )?,
        Applied::Merged
    );
    s.successor = Some(join);
    s.at = at;
    add_place(s, true).await?;
    // The old phone remains an occupied target until the group changes.
    // Its replacement can start over, but cannot bypass the old tree.
    replace(&s.server, &s.bo, &s.at.group).await
}

async fn invite(s: &Started) -> anyhow::Result<Member> {
    add_place(s, false).await?;
    another_phone(&s.server.db, &s.bo, &s.at.group).await
}

async fn add_place(s: &Started, successor: bool) -> anyhow::Result<()> {
    crate::db::ownership::tests::restart_member(
        s.server.db.clone(),
        s.room.id(),
        (s.kim.user, s.kim.secret.clone()),
        (
            s.bo.user,
            s.bo.secret.clone(),
            s.bo.session.binding().challenge.account.clone(),
        ),
        successor,
    )
    .await
}

async fn reviews(db: &Db) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM restart_reviews")
        .fetch_one(&db.pool)
        .await?)
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_loss_during_a_wait_cancels_the_restart_and_honors_succession()
-> anyhow::Result<()> {
    let mut s = channel_room("bo", true, true).await?;
    let mut member = Box::pin(invite_successor(&mut s)).await?;
    let phone = replace(&s.server, &s.kim, &s.at.group).await?;
    let pending = prepare(&s, &mut member).await?;
    assert!(matches!(
        pending.send(&s.server, member.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    let db = &s.server.db;
    let last = db.device_list(phone.user).await?.unwrap();
    Box::pin(crate::db::identity::tests::replace(&s.server, "kim", None)).await?;
    assert_eq!(reviews(db).await?, 0);
    assert!(db.find_user("kim").await?.is_some());
    let current = crate::db::ownership::tests::continue_after_closure(
        db,
        &s.room.id(),
        &member.session.binding().challenge.account,
        &member.secret,
    )
    .await?;
    let fresh = with_directory(&s, &mut member, &last).await?;
    assert_ne!(fresh.signed.digest(), pending.signed.digest());
    assert!(matches!(
        fresh.send(&s.server, member.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    fresh.approve(&s.server, &current, &member).await?;
    assert!(
        matches!(fresh.send(&s.server,member.user).await?,Some(Event::Status{status}) if status.outcome==Outcome::Accepted)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn close_during_review_transfers_only_to_an_accepted_successor_and_cancels_the_draft()
-> anyhow::Result<()> {
    use crate::db::RestrictionBy;
    for (successor, suspend, resume, kept) in [
        (true, false, false, true),
        (false, false, false, false),
        (true, true, false, false),
        (true, true, true, true),
    ] {
        let mut s = channel_room("bo", true, true).await?;
        let mut member = if successor {
            Box::pin(invite_successor(&mut s)).await?
        } else {
            invite(&s).await?
        };
        let phone = replace(&s.server, &s.kim, &s.at.group).await?;
        let one = prepare(&s, &mut member).await?;
        let db = &s.server.db;
        let reply = one.send(&s.server, member.user).await?;
        assert!(
            matches!(reply, Some(Event::WaitingForOwner { .. })),
            "unexpected reply {:?}",
            refusal(&reply)
        );
        assert_eq!(reviews(db).await?, 1);
        let last = db.device_list(phone.user).await?.unwrap();
        if suspend {
            let now = crate::history::now();
            assert!(
                db.suspend(RestrictionBy::fixture(), "kim", now + 3600, "review")
                    .await?
            );
            assert!(db.channel_suspended(&s.room.id()).await?);
            if resume {
                assert!(db.unsuspend(RestrictionBy::fixture(), "kim", now).await?);
            }
        }
        db.operator_closure(phone.user, &s.server.config).await?;
        assert_eq!(reviews(db).await?, 0);
        assert!(db.find_user("bo").await?.is_some());
        let channel = db.channel_by_room(&s.room.id()).await?;
        assert_eq!(channel.is_some(), kept);
        if kept {
            let staff = channel.unwrap().1.unwrap();
            let admins = staff.admins(None).unwrap().roster.admins;
            assert_eq!(admins.len(), 1);
            assert_eq!(
                admins[0].address,
                member.session.binding().challenge.account.address
            );
            assert_eq!(admins[0].level, Level::Owner);
            let new_owner = &member.session.binding().challenge.account;
            let current = crate::db::ownership::tests::continue_after_closure(
                db,
                &s.room.id(),
                new_owner,
                &member.secret,
            )
            .await?;
            let fresh = with_directory(&s, &mut member, &last).await?;
            assert_ne!(fresh.signed.digest(), one.signed.digest());
            assert_ne!(fresh.room.id(), one.room.id());
            assert!(member.device.draft(&one.room.id())?.is_none());
            assert!(member.device.restart_room(one.draft.attempt()).is_err());
            assert!(member.device.retained(one.draft.actor()).is_err());
            assert_eq!(
                member.device.restart_room(fresh.draft.attempt())?,
                fresh.room
            );
            let reply = fresh.send(&s.server, member.user).await?;
            assert!(
                matches!(reply,Some(Event::WaitingForOwner{owner,..}) if owner==member.session.binding().challenge.account)
            );
            fresh.approve(&s.server, &current, &member).await?;
            assert!(
                matches!(fresh.send(&s.server,member.user).await?,Some(Event::Status{status}) if status.outcome==Outcome::Accepted)
            );
            let final_state = db
                .channel_by_room(&fresh.room.id())
                .await?
                .unwrap()
                .1
                .unwrap();
            let mut rules = current.rules_for(&s.room.id(), None).unwrap();
            rules.room = fresh.room.id();
            assert_eq!(
                final_state.rules_for(&rules.room, None).as_ref(),
                Some(&rules)
            );
        }
        assert!(db.channel_by_room(&one.room.id()).await?.is_none());
        assert!(
            !matches!(s.server.restart_submit(member.user,&one.session,&one.mutation,&one.room.auth_key()).await?,Some(Event::Status{status}) if status.outcome==Outcome::Accepted)
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_returns_two_starters_compete_and_the_receipt_survives_an_interrupted_write()
-> anyhow::Result<()> {
    for private in [true, false] {
        let s = channel_room("bo", true, private).await?;
        let server = &s.server;
        let db = &server.db;
        let mut member = if private {
            Some(invite(&s).await?)
        } else {
            None
        };
        let mut phone = replace(server, &s.kim, &s.at.group).await?;
        let starter = member.as_mut().unwrap_or(&mut phone);
        let user = starter.user;
        let one = prepare(&s, starter).await?;
        assert_eq!(s.room.id() != one.room.id(), private);
        let (approval, other) = if private {
            let reply = one.send(server, user).await?;
            assert!(
                matches!(reply,Some(Event::WaitingForOwner{ref owner,..}) if *owner==phone.session.binding().challenge.account),
                "unexpected reply {:?}",
                refusal(&reply)
            );
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM group_uploads")
                    .fetch_one(&db.pool)
                    .await?,
                0
            );
            let two = prepare(&s, &mut phone).await?;
            assert!(matches!(
                two.send(server, phone.user).await?,
                Some(Event::WaitingForOwner { .. })
            ));
            assert_eq!(reviews(db).await?, 2);
            let approval = one.approve(server, &s.staff, &phone).await?;
            two.approve(server, &s.staff, &phone).await?;
            (Some(approval), Some(two))
        } else {
            (None, None)
        };
        sqlx::query("CREATE TRIGGER interrupt_restart BEFORE INSERT ON restart_receipts BEGIN SELECT RAISE(ABORT,'restart receipt interruption'); END").execute(&db.pool).await?;
        let fault = one.send(server, user).await;
        assert!(
            matches!(&fault,Err(e) if e.to_string().contains("restart receipt interruption")),
            "{:?}",
            fault.as_ref().err()
        );
        assert!(db.channel_by_room(&s.room.id()).await?.is_some());
        sqlx::query("DROP TRIGGER interrupt_restart")
            .execute(&db.pool)
            .await?;
        for _ in 0..2 {
            let event = server
                .restart_submit(user, &one.session, &one.mutation, &one.room.auth_key())
                .await?;
            assert!(
                matches!(event, Some(Event::Status{ref status}) if status.outcome==Outcome::Accepted),
                "{:?}",
                refusal(&event)
            );
        }
        let ask = Request::RestartResult {
            attempt: one.mutation.attempt.clone(),
        };
        let Some(Event::Restarted { receipt }) =
            server.restart_state(user, &one.session, &ask).await?
        else {
            panic!("missing receipt");
        };
        let keys = crate::federation::keys::published(db, crate::history::now()).await?;
        assert_eq!(
            receipt.open(&keys[0].key).unwrap().approval,
            approval.as_ref().map(|a| a.decision.digest())
        );
        let prior = s.start.head().open(&s.start.actor().device_key).unwrap();
        let anchor = hermod_proto::restart::replay::Anchor {
            previous: prior,
            receipt: receipt.clone(),
            pin: private.then(|| s.staff.admins(None).unwrap().pin),
        };
        let inspect = Request::RestartProof {
            attempt: one.mutation.attempt.clone(),
            anchor: Box::new(anchor.clone()),
        };
        let Some(Event::RestartProof { headers, .. }) =
            server.restart_state(user, &one.session, &inspect).await?
        else {
            panic!("missing winning proof");
        };
        assert!(anchor.verify(
            HOST,
            &one.mutation.attempt,
            &headers,
            &keys,
            crate::history::now()
        ));
        assert_eq!(
            headers.control.as_ref().map(|c| &c.approval),
            approval.as_ref()
        );
        assert_eq!(
            receipt.open(&keys[0].key).unwrap().next,
            one.draft.head().digest()
        );
        assert_eq!(reviews(db).await?, 0);
        if let Some(loser) = other {
            assert!(
                matches!(loser.send(server,phone.user).await?,Some(Event::Restarted{receipt:winner}) if winner==receipt)
            );
            // The losing destination never became a room. Use the
            // continuing device's authenticated predecessor binding.
            assert!(
                server
                    .restart_state(phone.user, &loser.session, &inspect)
                    .await?
                    .is_none()
            );
            let Some(Event::RestartProof { headers: other, .. }) = server
                .restart_state(phone.user, &phone.session, &inspect)
                .await?
            else {
                panic!("missing proof for competing starter");
            };
            assert_eq!(other, headers);
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM group_uploads")
                    .fetch_one(&db.pool)
                    .await?,
                0
            );
            assert!(db.channel_by_room(&loser.room.id()).await?.is_none());
        }
        let live = live::Live::load(&mut *db.pool.acquire().await?, &one.room.id())
            .await?
            .unwrap();
        assert_eq!(live.at.group, one.mutation.attempt.group);
        assert_eq!(live.at.epoch, 1);
        assert_eq!(live.signed, *one.draft.head());
        assert_eq!(live.places, [one.draft.actor().clone()]);
        assert!(db.channel_by_room(&one.room.id()).await?.is_some());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_returning_owner_reviews_the_old_group_before_obtaining_the_new_room()
-> anyhow::Result<()> {
    Box::pin(deliver_restart(false)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_later_responder_can_finish_a_private_restart_with_the_starter_offline()
-> anyhow::Result<()> {
    Box::pin(deliver_restart(true)).await
}

// An acceptance without an MLS join still has a disclosure cutoff.
// A restart cannot refresh it or let a replacement place inherit it.
async fn invitation_limits(db: &Db, room: &str) -> anyhow::Result<()> {
    use hermod_proto::objects::{REPLAY_COMMITS, REPLAY_DAYS};
    let (time, elapsed): (i64, i64) =
        sqlx::query_as("SELECT accepted,last_epoch-epoch FROM invitation_windows WHERE room=?")
            .bind(room)
            .fetch_one(&db.pool)
            .await?;
    let end = time + i64::try_from(REPLAY_DAYS)? * 86400;
    let last = i64::try_from(REPLAY_COMMITS)? - elapsed;
    let count = "SELECT (SELECT count(*) FROM invitation_windows),(SELECT count(*) FROM invitation_readers)";
    for (epoch, at) in [(1, end), (last, time)] {
        let mut tx = db.pool.begin().await?;
        for (e, t, want) in [(last - 1, end - 1, 1), (epoch, at, 0)] {
            crate::db::groups::replay::prune(&mut tx, room, e, t).await?;
            let counts: (i64, i64) = sqlx::query_as(count).fetch_one(&mut *tx).await?;
            assert_eq!(counts, (want, want));
        }
        tx.rollback().await?;
    }
    let mut tx = db.pool.begin().await?;
    sqlx::query(
        "DELETE FROM account_places WHERE channel=(SELECT id FROM channels WHERE room_id=?)",
    )
    .bind(room)
    .execute(&mut *tx)
    .await?;
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(count)
            .fetch_one(&mut *tx)
            .await?,
        (0, 0)
    );
    tx.rollback().await?;
    Ok(())
}

async fn deliver_restart(later: bool) -> anyhow::Result<()> {
    use hermod_e2ee::{
        admission::{Gate, Review as AdmissionReview},
        grant::{Checkpoint, Transition},
        round::restart::{Recovery, Right},
    };
    use hermod_mls::coverage::Frozen;
    use hermod_proto::{
        objects::Transfer,
        restart::{
            Basis,
            approval::{Review, Reviewer},
            replay::Anchor,
        },
    };
    let s = channel_room("bo", true, true).await?;
    let server = &s.server;
    let db = &server.db;
    let mut member = invite(&s).await?;
    let mut owner = replace(server, &s.kim, &s.at.group).await?;
    let draft = prepare(&s, &mut member).await?;
    assert!(matches!(
        draft.send(server, member.user).await?,
        Some(Event::WaitingForOwner { .. })
    ));
    let approved = draft.approve(server, &s.staff, &owner).await?;
    let Some(Event::Status { status }) = draft.send(server, member.user).await? else {
        panic!("missing start status")
    };
    let lookup = Request::RestartFollow {
        channel: s.channel.clone(),
        previous: s.at.group.clone(),
    };
    assert!(
        server
            .restart_state(s.kim.user, &s.kim.session, &lookup)
            .await?
            .is_none()
    );
    let mut wrong = s.channel.clone();
    wrong.creation = Id::fresh();
    let other = Request::RestartFollow {
        channel: wrong,
        previous: s.at.group.clone(),
    };
    assert!(
        server
            .restart_state(owner.user, &owner.session, &other)
            .await?
            .is_none()
    );
    let Some(Event::Restarted { receipt }) = server
        .restart_state(owner.user, &owner.session, &lookup)
        .await?
    else {
        panic!("no winning receipt on prior binding")
    };
    invitation_limits(db, &status.attempt.group.room).await?;
    let prior = s.start.head().open(&s.start.actor().device_key).unwrap();
    let pin = s.staff.admins(None).unwrap().pin;
    let expected = Anchor {
        previous: prior.clone(),
        pin: Some(pin.clone()),
        receipt: receipt.clone(),
    };
    let ask = Request::RestartProof {
        attempt: status.attempt.clone(),
        anchor: Box::new(expected.clone()),
    };
    let Some(Event::RestartProof { headers, recipient }) = server
        .restart_state(owner.user, &owner.session, &ask)
        .await?
    else {
        panic!("no checkpoint")
    };
    let keys = crate::federation::keys::published(db, crate::history::now()).await?;
    let origin = keys[0].origin(HOST);
    assert_eq!(headers.state, draft.signed);
    assert_eq!(&headers.head, draft.draft.head());
    assert!(expected.verify(
        HOST,
        &status.attempt,
        &headers,
        &keys,
        crate::history::now()
    ));
    let control = headers.control.as_ref().unwrap();
    assert_eq!(control.approval, approved);
    assert_eq!(control.previous, s.staff);
    let approved = &control.approval;
    let old = Base {
        at: &draft.state.position,
        channel: &s.channel,
        installed: Some(&s.key),
        occupied: std::slice::from_ref(s.start.actor()),
        previous: Some((s.start.head(), &prior)),
    };
    let place = recipient.open(&origin.key.key).unwrap();
    let Basis::Owner { assignment, .. } = &place.basis else {
        panic!("wrong assignment")
    };
    let list = db.device_list(owner.user).await?.unwrap();
    let right = Right {
        place: &place,
        signed: &recipient,
        issuer: origin.key.key.as_slice().try_into()?,
        current: &list,
    };
    let review = Review {
        state: &draft.state,
        channel: &control.previous,
        assignment: Reviewer::Owner(assignment),
        frozen: headers.state.digest(),
        request: &headers.request,
        next: &headers.head,
        starter: &headers.starter,
    };
    let checkpoint = Checkpoint {
        review: &review,
        anchor: &prior,
        state: &headers.state,
        issuer: &origin,
        approval: approved,
        receipt: &receipt,
        origin: &origin,
    };
    let request = owner.device.request_restart_evidence(&checkpoint, &right)?;
    let query = Request::RestartKey {
        request: request.clone(),
    };
    for _ in 0..2 {
        assert!(
            matches!(server.restart_state(owner.user,&owner.session,&query).await?,Some(Event::Received{request:d}) if d==request.digest())
        );
    }
    let poll = Request::NextRestartKey {
        position: status.current.clone(),
        after: None,
    };
    let Some(Event::RestartKeyRequested {
        request: pending,
        recipient: who,
        place: confirmed,
    }) = server
        .restart_state(member.user, &draft.session, &poll)
        .await?
    else {
        panic!("missing request")
    };
    assert_eq!(pending, request);
    assert_eq!(confirmed, recipient);
    let transition = Transition {
        channel: &control.previous,
        reviewer: Reviewer::Member(&pin),
        approval: approved,
        verified: &draft.verified,
        origin: &origin,
        receipt: &receipt,
        start: &headers.request,
        next: &headers.head,
        starter: draft.draft.actor(),
    };
    assert!(member.device.settle_private_restart(&status, &transition)?);
    let first = headers.head.open(&headers.starter.key).unwrap();
    let base = Base {
        at: &status.current,
        channel: &s.channel,
        installed: Some(&s.key),
        occupied: std::slice::from_ref(draft.draft.actor()),
        previous: Some((&headers.head, &first)),
    };
    let Some(Event::State { state }) = server.group_state(member.user, &draft.session).await?
    else {
        panic!("missing live state")
    };
    member
        .device
        .synchronize(&base, &origin, &state, |_, _| false)?;
    let starter_list = db.device_list(member.user).await?.unwrap();
    assert_eq!(
        member
            .device
            .review(&base, true, |_| AdmissionReview::Authorized(&starter_list))?,
        Gate::Released
    );
    let grant =
        member
            .device
            .grant_restart_key(&transition, &base, &draft.room, &request, &who, &right)?;
    let mut a = status.attempt.clone();
    a.attempt = Id::fresh();
    a.base = status.current.epoch;
    a.revision = status.current.revision;
    a.control_revision = status.current.control_revision;
    a.operation = Operation::Control;
    let m = member
        .device
        .authorize_change(
            &draft.proof,
            a,
            serde_json::to_vec(&Change::Grant {
                grant: grant.clone(),
            })?,
        )
        .unwrap();
    for _ in 0..2 {
        assert!(
            matches!(db.owner_submit(member.user,&draft.session,&m).await?,Some(Event::Received{request:d}) if d==grant.digest())
        );
    }
    let Some(Event::RestartKeyGranted { grant: answer }) = server
        .restart_state(owner.user, &owner.session, &query)
        .await?
    else {
        panic!("missing grant")
    };
    assert_eq!(grant, answer);
    let mut sealed = Vec::new();
    let start = headers.request.open(&headers.starter.key).unwrap();
    for mut manifest in start.create.objects {
        manifest.transfer = Transfer::Fetch {
            snapshot: draft.state.snapshot,
        };
        if manifest.object == Object::InitialInfo {
            let fetch = Request::Fetch { manifest, index: 0 };
            assert!(
                server
                    .restart_state(owner.user, &owner.session, &fetch)
                    .await?
                    .is_none()
            );
        } else if manifest.object == Object::RestartEvidence {
            sealed.push(read(server, &owner, &manifest).await?);
        }
    }
    use hermod_e2ee::grant::Responder;
    let evidence_signer =
        Responder::listed(&answer.grant_locator().unwrap(), &starter_list).unwrap();
    let opened = owner.device.open_restart_evidence(
        &checkpoint,
        &right,
        &request,
        &evidence_signer,
        &answer,
        sealed.iter().map(Vec::as_slice),
    )?;
    let frozen = Frozen {
        anchor: &prior,
        origin: &origin,
        signed: &opened.proof.state,
        tree: &opened.proof.tree,
        sealed_info: &opened.proof.info,
        pages: &opened.proof.pages,
    };
    let checked = Recovery {
        old_room: &s.room,
        base: &old,
        frozen: &frozen,
    }
    .verify(&owner.device, &mut Delisted(&list, &origin, None))?;
    let trusted = Transition {
        verified: &checked,
        reviewer: Reviewer::Owner(assignment),
        ..transition
    };
    let next = owner.device.request_restart_key(&trusted, &right)?;
    let key = Request::RestartKey {
        request: next.clone(),
    };
    assert!(matches!(
        server
            .restart_state(owner.user, &owner.session, &key)
            .await?,
        Some(Event::Received { .. })
    ));
    assert!(
        matches!(server.restart_state(member.user,&draft.session,&poll).await?,Some(Event::RestartKeyRequested{request,..}) if request==next)
    );
    assert!(
        server
            .restart_state(owner.user, &owner.session, &query)
            .await?
            .is_none()
    );
    assert!(
        db.owner_submit(member.user, &draft.session, &m)
            .await?
            .is_none()
    );
    let room_grant =
        member
            .device
            .grant_restart_key(&transition, &base, &draft.room, &next, &who, &right)?;
    let mut deliver = m.attempt.clone();
    deliver.attempt = Id::fresh();
    let change = member
        .device
        .authorize_change(
            &draft.proof,
            deliver,
            serde_json::to_vec(&Change::Grant {
                grant: room_grant.clone(),
            })?,
        )
        .unwrap();
    assert!(
        matches!(db.owner_submit(member.user,&draft.session,&change).await?,Some(Event::Received{request:d}) if d==room_grant.digest())
    );
    let (expected_grant, delivery_head, senders) = if later {
        // Another verified device of Bo joins before the reply is
        // delivered. The original grant is now stale. The starter
        // makes no more requests and does not sign its replacement.
        let mut responder = another_phone(db, &member, &status.current.group).await?;
        let (joined, position) = owners::join(server, &draft.room, &mut responder, &s.key).await?;
        assert_eq!(position.epoch, 2);
        assert!(
            matches!(server.restart_state(owner.user,&owner.session,&key).await?,
            Some(Event::Received{request}) if request==next.digest())
        );
        let poll = Request::NextRestartKey {
            position: position.clone(),
            after: None,
        };
        assert!(
            matches!(server.restart_state(responder.user,&responder.session,&poll).await?,
            Some(Event::RestartKeyRequested{request,..}) if request==next)
        );
        let after = joined.head().open(&joined.actor().device_key).unwrap();
        let current = Base {
            at: &position,
            channel: &s.channel,
            installed: Some(&s.key),
            occupied: &[draft.draft.actor().clone(), joined.actor().clone()],
            previous: Some((joined.head(), &after)),
        };
        let lists = db.device_list(responder.user).await?.unwrap();
        let state = responder.state(server).await?;
        responder
            .device
            .synchronize(&current, &origin, &state, |_, _| false)?;
        assert_eq!(
            responder
                .device
                .review(&current, true, |_| AdmissionReview::Authorized(&lists))?,
            Gate::Released
        );
        let replacement = responder.device.grant_restart_key(
            &transition,
            &current,
            &draft.room,
            &next,
            &who,
            &right,
        )?;
        let update = responder
            .device
            .authorize_change(
                &responder.proof,
                current.attempt(Operation::Control),
                serde_json::to_vec(&Change::Grant {
                    grant: replacement.clone(),
                })?,
            )
            .unwrap();
        assert!(
            matches!(db.owner_submit(responder.user,&responder.session,&update).await?,
            Some(Event::Received{request}) if request==replacement.digest())
        );
        (replacement, joined.head().digest(), lists)
    } else {
        (room_grant, headers.head.digest(), starter_list)
    };
    let Some(Event::RestartKeyGranted { grant: received }) = server
        .restart_state(owner.user, &owner.session, &key)
        .await?
    else {
        panic!("missing room grant")
    };
    assert_eq!(received, expected_grant);
    let by = received.grant_locator().unwrap();
    let sender = Responder::listed(&by, &senders).unwrap();
    let mut isolated = owner
        .device
        .open_restart_key(&trusted, &right, &next, &sender, &received)?
        .from_inspection(&trusted, &opened)?;
    assert_eq!(isolated.complete(), !later);
    let mut read_page = None;
    while !isolated.complete() {
        let pending = isolated.request(&owner.device, owner.session.binding())?;
        let ask = pending.request();
        assert!(
            server
                .restart_state(s.kim.user, &s.kim.session, &ask)
                .await?
                .is_none()
        );
        let part = server
            .restart_state(owner.user, &owner.session, &ask)
            .await?
            .context("missing new handshake")?;
        isolated = isolated.receive(
            &owner.device,
            owner.session.binding(),
            &keys,
            pending,
            &part,
            |_, side, note| {
                if side.actor != by {
                    return false;
                }
                let Some(data) = note else { return false };
                let Ok(n) = serde_json::from_slice::<hermod_proto::JoinNote>(data) else {
                    return false;
                };
                n.accept
                    .is_some_and(|a| a.holds(&s.room.id(), &by.account.identity))
                    && n.ticket
                        .is_some_and(|t| t.holds(&s.room.id(), &s.kim.secret.identity_key()))
            },
        )?;
        read_page = Some(ask);
    }
    assert!(isolated.complete());
    assert_eq!(
        isolated.accept(&owner.device, &trusted, &right, delivery_head, |_| Some(
            senders.clone()
        ))?,
        draft.room
    );
    assert!(!owner.device.is_ready(&draft.room.id()));
    let time = crate::history::now();
    sqlx::query("UPDATE group_replay SET accepted=? WHERE epoch=1")
        .bind(time - i64::try_from(hermod_proto::objects::REPLAY_DAYS)? * 86400)
        .execute(&db.pool)
        .await?;
    db.retire_unopened(time).await?;
    if let Some(query) = read_page {
        assert!(
            server
                .restart_state(owner.user, &owner.session, &query)
                .await?
                .is_none()
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM restart_headers")
            .fetch_one(&db.pool)
            .await?,
        0
    );
    assert!(
        server
            .restart_state(owner.user, &owner.session, &ask)
            .await?
            .is_none()
    );
    assert!(matches!(
        server
            .restart_state(owner.user, &owner.session, &lookup)
            .await?,
        Some(Event::Restarted { .. })
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM restart_evidence")
            .fetch_one(&db.pool)
            .await?,
        0
    );
    let empty = owner.secret.sign_device_list("kim@example.org", 4, vec![]);
    assert!(db.set_device_list(owner.user, 4, &empty, 0, &[]).await?);
    assert!(
        server
            .restart_state(member.user, &draft.session, &poll)
            .await?
            .is_none()
    );
    assert!(
        server
            .restart_state(owner.user, &owner.session, &key)
            .await?
            .is_none()
    );
    db.retire_unopened(time + hermod_proto::restart::GRANT_SECONDS)
        .await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM restart_requests")
            .fetch_one(&db.pool)
            .await?,
        0
    );
    Ok(())
}

async fn replace(server: &AppState, old: &Member, group: &Group) -> anyhow::Result<Member> {
    let db = &server.db;
    let mut phone = another_phone(db, old, group).await?;
    let account = phone.session.binding().challenge.account.clone();
    let list = phone.secret.sign_device_list(
        &account.address,
        3,
        vec![DeviceEntry {
            device: phone.device.id().into(),
            key: phone.device.device_key(),
        }],
    );
    assert!(db.set_device_list(phone.user, 3, &list, 0, &[]).await?);
    let at = crate::history::now();
    let pending = Pending::issue(
        HOST.into(),
        HOST.into(),
        account,
        group.room.clone(),
        Id::fresh(),
        at,
    )
    .unwrap();
    phone.proof = phone
        .slot
        .proof(&phone.device, HOST, pending.challenge(), &list)?;
    phone.session = pending.accept(phone.proof.clone(), &list, at).unwrap();
    Ok(phone)
}

async fn read(server: &AppState, member: &Member, m: &Manifest) -> anyhow::Result<Vec<u8>> {
    let mut bytes = vec![];
    for index in 0..m.count {
        let ask = Request::Fetch {
            manifest: m.clone(),
            index,
        };
        let Some(Event::Part { part }) = server
            .restart_state(member.user, &member.session, &ask)
            .await?
        else {
            panic!("missing restart page")
        };
        assert_eq!(part.manifest, *m);
        assert_eq!(part.index, index);
        bytes.extend(part.bytes);
    }
    assert!(m.matches(&bytes));
    Ok(bytes)
}

async fn freeze(
    server: &AppState,
    member: &Member,
) -> anyhow::Result<(
    Signed<RestartState>,
    RestartState,
    Signed<hermod_proto::restart::Place>,
)> {
    let keys = crate::federation::keys::published(&server.db, crate::history::now()).await?;
    let key = &keys[0].key;
    let state = member.state(server).await?.open(key).unwrap();
    assert!(state.held);
    let ask = Request::RestartState {
        position: state.position.clone(),
    };
    let Some(Event::RestartState {
        state: signed,
        place,
    }) = server
        .restart_state(member.user, &member.session, &ask)
        .await?
    else {
        panic!("no restart state")
    };
    let snapshot = signed.open(key).unwrap();
    assert_eq!(snapshot.position, state.position);
    assert_eq!(
        place.open(key).unwrap().account,
        member.session.binding().challenge.account
    );
    Ok((signed, snapshot, place))
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_eligible_replacement_gets_the_complete_frozen_snapshot() -> anyhow::Result<()> {
    for private in [true, false] {
        let Started {
            server,
            room,
            kim,
            bo,
            at,
            start,
            ..
        } = channel_room("bo", true, private).await?;
        let ask = Request::RestartState {
            position: at.clone(),
        };
        assert!(
            server
                .restart_state(kim.user, &kim.session, &ask)
                .await?
                .is_none()
        );
        let phone = replace(&server, &kim, &at.group).await?;
        let (signed, state, _) = freeze(&server, &phone).await?;
        assert_eq!(state.authority.private, private);
        assert_eq!(state.head, *start.head());
        assert_eq!(freeze(&server, &phone).await?.0, signed);
        let ask = Request::RestartState {
            position: state.position.clone(),
        };
        for blocked in [&kim, &bo] {
            assert!(
                server
                    .restart_state(blocked.user, &blocked.session, &ask)
                    .await?
                    .is_none()
            );
        }
        let info = read(&server, &phone, &state.sealed_info).await?;
        assert_eq!(info, start.object(Object::SealedInfo).unwrap());
        assert_ne!(info, start.object(Object::InitialInfo).unwrap());
        let tree = read(&server, &phone, &state.tree).await?;
        assert!(!tree.is_empty());
        assert_eq!(state.evidence.len(), 1);
        let bytes = read(&server, &phone, &state.evidence[0]).await?;
        let page: hermod_proto::restart::RestartPage = serde_json::from_slice(&bytes)?;
        assert_eq!(page.proposals[0].target.place, *start.actor());
        assert_eq!(page.causes.len(), 1);
        assert!(
            server
                .db
                .send_permit(&room.id(), phone.user, Some(&phone.session), Some(at.epoch))
                .await?
                .is_none()
        );
    }
    Ok(())
}
