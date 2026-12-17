use super::*;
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
);
impl hermod_mls::coverage::Review for Delisted<'_> {
    fn admission_proofs(&mut self, p: &hermod_proto::restart::RestartPage) -> bool {
        p.admissions.is_empty() && p.supporting.is_empty()
    }
    fn supported(&mut self, p: &Admission, e: &hermod_proto::proposed::Evidence) -> bool {
        e.source.covers_delisting(p, self.0)
            || e.source.covers_closure(p, self.1, crate::history::now())
    }
}

struct Prepared {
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
    let anchor = start.head().open(&start.actor().device_key).unwrap();
    let base = Base {
        channel,
        at: &state.position,
        installed: Some(key),
        occupied: std::slice::from_ref(start.actor()),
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
    let (room, draft) = starter.device.start_over(
        &recovery,
        &right,
        key,
        state.authority.private,
        &mut Delisted(changed, &origin),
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
        draft,
        room,
        session,
        mutation,
        signed,
        state,
    })
}

async fn invite(s: &Started, successor: bool) -> anyhow::Result<Member> {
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
    .await?;
    another_phone(&s.server.db, &s.bo, &s.at.group).await
}

async fn reviews(db: &Db) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar("SELECT COUNT(*) FROM restart_reviews")
        .fetch_one(&db.pool)
        .await?)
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
        let s = channel_room("bo", true, true).await?;
        let mut member = invite(&s, successor).await?;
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
            Some(invite(&s, false).await?)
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
        let Some(Event::Restarted {
            receipt,
            approval: applied,
        }) = server.restart_state(user, &one.session, &ask).await?
        else {
            panic!("missing receipt");
        };
        assert_eq!(applied, approval);
        let keys = crate::federation::keys::published(db, crate::history::now()).await?;
        assert_eq!(
            receipt.open(&keys[0].key).unwrap().next,
            one.draft.head().digest()
        );
        assert_eq!(reviews(db).await?, 0);
        if let Some(loser) = other {
            assert!(
                matches!(loser.send(server,phone.user).await?,Some(Event::Restarted{receipt:winner,approval:other}) if winner==receipt && other==approval)
            );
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
