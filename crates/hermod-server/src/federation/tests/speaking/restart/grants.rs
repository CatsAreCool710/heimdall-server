//! Neither the starter nor the old live connection is available to Kim.
//! The responder has a room key, but Kim must learn its admission over
//! the wire and validate it starting at the sealed first head.
use super::*;
use hermod_e2ee::{
    admission::{Gate, Review as AdmissionReview},
    grant::{Checkpoint, Responder, Transition},
};
use hermod_proto::{
    binding::Operation,
    objects::Transfer,
    record::Signed,
    restart::{Place, RestartHeaders, RestartKeyGrant, RestartKeyRequest, approval::Reviewer},
    wire::Change,
};

pub(super) struct Prior<'a> {
    pub room: &'a RoomKey,
    pub history: &'a [Draft],
    pub installed: &'a hermod_proto::keylog::Proposer,
    pub removed: &'a hermod_proto::SignedDeviceList,
    pub keys: &'a [hermod_proto::federation::ServerKey],
    pub anchor: &'a Anchor,
}

pub(super) async fn invite(
    state: &AppState,
    group: &Group,
    room: &RoomKey,
    owner: &Phone,
) -> anyhow::Result<Phone> {
    let bo = Phone::registered(&state.db, &state.key_log, group, 3, "bo", ORG).await?;
    let local = state.db.find_user("bo").await?.unwrap().id;
    let ticket = JoinTicket::random();
    let signed = owner.device.secret().unwrap().sign_ticket(
        &room.id(),
        &owner.login.account.address,
        (&ticket.hash(), &ticket.key()),
        &TicketTerms::default(),
        clock(),
    );
    let accepted = bo.device.secret().unwrap().sign_join_accept(
        &room.id(),
        &bo.login.account.address,
        &ticket,
        0,
        false,
        clock(),
    );
    state
        .db
        .join_with_ticket(&room.id(), local, &accepted, &signed, None, false)
        .await?;
    Ok(bo)
}

pub(super) struct Later {
    bo: Phone,
    user: i64,
    active: Activated,
    joined: Draft,
    at: Position,
}

pub(super) async fn later(
    state: &AppState,
    mut bo: Phone,
    active: Activated,
) -> anyhow::Result<Box<Later>> {
    let user = state.db.find_user("bo").await?.unwrap().id;
    bo.slot = bo
        .device
        .enroll(&bo.login.account, &active.first.attempt().group)?;
    let (joined, at) = Box::pin(join(
        state,
        &active.room,
        &mut bo,
        user,
        std::slice::from_ref(&active.first),
    ))
    .await?;
    assert_eq!(at.epoch, 2);
    Ok(Box::new(Later {
        bo,
        user,
        active,
        joined,
        at,
    }))
}

impl Later {
    async fn answer(
        &mut self,
        state: &AppState,
        returning: &mut Returning<'_>,
        transition: &Transition<'_>,
        right: &Right<'_>,
        request: &Signed<RestartKeyRequest>,
    ) -> anyhow::Result<Signed<RestartKeyGrant>> {
        let query = Request::RestartKey {
            request: request.clone(),
        };
        assert!(
            matches!(returning.ask(query.clone()).await?,Event::Received{request:d} if d==request.digest())
        );
        let (bound, proof) = session(&self.bo, &self.active.room, ORG, &self.bo.slot)?;
        let poll = Request::NextRestartKey {
            position: self.at.clone(),
            after: None,
        };
        let Some(Event::RestartKeyRequested {
            request: pending,
            recipient,
            place,
        }) = state.restart_state(self.user, &bound, &poll).await?
        else {
            panic!("missing grant request")
        };
        assert_eq!(&pending, request);
        assert_eq!(&place, right.signed);
        // Bo has an active request and a confirmed new leaf, but was
        // absent from the prior tree when Kim accepted her invitation.
        // The transition supplied by this fixture gives him no right
        // to recover a label from either grant request.
        let Basis::Invitation { proof: digest } = right.place.basis else {
            unreachable!()
        };
        let scope = hermod_proto::restart::invitation::Scope {
            channel: right.place.authority.channel.clone(),
            previous: transition.verified.state().position.group.clone(),
            frozen: transition.verified.frozen(),
            attempt: self.active.first.attempt().clone(),
            place: digest,
            review: hermod_proto::restart::invitation::Review::Recipient {
                receipt: transition.receipt.digest(),
                request: pending.digest(),
            },
        };
        let lookup = self
            .bo
            .device
            .request_restart_invitation(bound.binding(), scope)?;
        assert!(
            state
                .restart_state(self.user, &bound, &lookup.request())
                .await?
                .is_none()
        );
        let Some(Event::State { state: signed }) = state.group_state(self.user, &bound).await?
        else {
            panic!("missing live state")
        };
        let key = state.key_log.current_proposer().await?;
        let head = self
            .joined
            .head()
            .open(&self.joined.actor().device_key)
            .unwrap();
        let base = Base {
            at: &self.at,
            channel: &head.channel,
            occupied: &[
                self.active.first.actor().clone(),
                self.joined.actor().clone(),
            ],
            previous: Some((self.joined.head(), &head)),
            installed: Some(&key),
        };
        self.bo
            .device
            .synchronize(&base, transition.origin, &signed, |_, _| false)?;
        let ana = state.db.find_user("ana").await?.unwrap().id;
        let list = state.db.device_list(ana).await?.unwrap();
        assert_eq!(
            self.bo
                .device
                .review(&base, true, |a| AdmissionReview::Authorized(
                    if a.account == self.bo.login.account {
                        &self.bo.list
                    } else {
                        &list
                    }
                ))?,
            Gate::Released
        );
        let grant = self.bo.device.grant_restart_key(
            &Transition {
                verified: &self.active.verified,
                ..*transition
            },
            &base,
            &self.active.room,
            request,
            &recipient,
            right,
        )?;
        let change = self
            .bo
            .device
            .authorize_change(
                &proof,
                base.attempt(Operation::Control),
                serde_json::to_vec(&Change::Grant {
                    grant: grant.clone(),
                })?,
            )
            .unwrap();
        assert!(
            matches!(state.db.owner_submit(self.user,&bound,&change).await?,Some(Event::Received{request:d}) if d==grant.digest())
        );
        let Event::RestartKeyGranted { grant: answer } = returning.ask(query).await? else {
            panic!("missing grant on follower")
        };
        assert_eq!(answer, grant);
        Ok(answer)
    }

    pub(super) async fn verify(
        mut self: Box<Self>,
        state: &AppState,
        mut returning: Returning<'_>,
        past: Prior<'_>,
        headers: &RestartHeaders,
        recipient: &Signed<Place>,
    ) -> anyhow::Result<()> {
        let origin = past.keys[0].origin(ORG);
        let snapshot = headers.state.open(&origin.key.key).unwrap();
        let control = headers.control.as_ref().unwrap();
        let prior = &past.anchor.previous;
        let pin = past.anchor.pin.as_ref().unwrap();
        let current = returning.kim.list.clone();
        let right = Right {
            place: &recipient.open(&origin.key.key).unwrap(),
            signed: recipient,
            issuer: origin.key.key.as_slice().try_into()?,
            current: &current,
        };
        let review = Review {
            assignment: Reviewer::Member(pin),
            channel: &control.previous,
            state: &snapshot,
            frozen: headers.state.digest(),
            request: &headers.request,
            next: &headers.head,
            starter: &headers.starter,
        };
        let checkpoint = Checkpoint {
            review: &review,
            anchor: prior,
            state: &headers.state,
            issuer: &origin,
            approval: &control.approval,
            receipt: &past.anchor.receipt,
            origin: &origin,
        };
        let request = returning
            .kim
            .device
            .request_restart_evidence(&checkpoint, &right)?;
        let first = headers.head.open(&headers.starter.key).unwrap();
        let verified = self.active.verified.clone();
        let responder = Transition {
            channel: &control.previous,
            reviewer: Reviewer::Member(pin),
            approval: &control.approval,
            verified: &verified,
            origin: &origin,
            receipt: &past.anchor.receipt,
            start: &headers.request,
            next: &headers.head,
            starter: &first.actor,
        };
        let mut sealed = Vec::new();
        for mut m in headers
            .request
            .open(&headers.starter.key)
            .unwrap()
            .create
            .objects
        {
            if m.object == Object::RestartEvidence {
                m.transfer = Transfer::Fetch {
                    snapshot: snapshot.snapshot,
                };
                sealed.push(returning.read(m).await?);
            }
        }
        let list = state.db.device_list(self.user).await?.unwrap();
        let evidence =
            Box::pin(self.answer(state, &mut returning, &responder, &right, &request)).await?;
        let signer = Responder::listed(&evidence.grant_locator().unwrap(), &list).unwrap();
        let opened = returning.kim.device.open_restart_evidence(
            &checkpoint,
            &right,
            &request,
            &signer,
            &evidence,
            sealed.iter().map(Vec::as_slice),
        )?;
        let frozen = Frozen {
            anchor: prior,
            origin: &origin,
            signed: &opened.proof.state,
            tree: &opened.proof.tree,
            sealed_info: &opened.proof.info,
            pages: &opened.proof.pages,
        };
        let occupied: Vec<_> = past.history.iter().map(|d| d.actor().clone()).collect();
        let old = Base {
            at: &snapshot.position,
            channel: &prior.channel,
            installed: Some(past.installed),
            occupied: &occupied,
            previous: Some((past.history.last().unwrap().head(), prior)),
        };
        let mut removed = Removed {
            lists: [past.removed, &current, &list],
            closure: None,
            saw_closure: false,
        };
        let checked = Recovery {
            old_room: past.room,
            base: &old,
            frozen: &frozen,
        }
        .verify(&returning.kim.device, &mut removed)?;
        let trusted = Transition {
            verified: &checked,
            ..responder
        };
        let next = returning.kim.device.request_restart_key(&trusted, &right)?;
        let grant = Box::pin(self.answer(state, &mut returning, &trusted, &right, &next)).await?;
        let by = grant.grant_locator().unwrap();
        assert_ne!(by, first.actor);
        let sender = Responder::listed(&by, &list).unwrap();
        let delivery = grant.open(&by.device_key).unwrap().head;
        let mut isolated = returning
            .kim
            .device
            .open_restart_key(&trusted, &right, &next, &sender, &grant)?
            .from_inspection(&trusted, &opened)?;
        assert!(!isolated.complete());
        while !isolated.complete() {
            let pending = isolated.request(&returning.kim.device, returning.binding)?;
            let reply = returning.ask(pending.request()).await?;
            isolated = isolated.receive(
                &returning.kim.device,
                returning.binding,
                past.keys,
                pending,
                &reply,
                |_, side, note| {
                    if side.actor != by {
                        return false;
                    }
                    let Some(data) = note else { return false };
                    let Ok(n) = serde_json::from_slice::<hermod_proto::JoinNote>(data) else {
                        return false;
                    };
                    n.accept
                        .is_some_and(|a| a.holds(&past.room.id(), &by.account.identity))
                        && n.ticket.is_some_and(|t| {
                            t.holds(&past.room.id(), &occupied[0].account.identity)
                        })
                },
            )?;
        }
        let accepted = isolated.accept(
            &returning.kim.device,
            &trusted,
            &right,
            delivery,
            |sender| (*sender == by).then(|| list.clone()),
        )?;
        assert_eq!(accepted, self.active.room);
        assert!(!returning.kim.device.is_ready(&accepted.id()));
        Ok(())
    }
}
