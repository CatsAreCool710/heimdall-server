//! Restart recovery has two independent bindings. A recipient proves
//! possession in the original room. A responder belongs to the new one.
//! Never use the name of a channel to associate them.
use super::*;
pub(super) mod handshakes;
pub(super) mod invitations;
use hermod_proto::{
    binding::Group,
    control::Authority,
    objects::{REPLAY_COMMITS, REPLAY_DAYS},
    restart::{Purpose, RestartHeaders, RestartKeyGrant, RestartKeyRequest, Scope},
};

fn exclusions(room: &str, d: &Device) -> [Digest; 3] {
    let id = &d.account.incarnation.0;
    [
        Digest::of("restart excluded key", &[room.as_bytes(), &d.key]),
        Digest::of(
            "restart excluded device",
            &[room.as_bytes(), id, d.id.as_bytes()],
        ),
        Digest::of("restart excluded account", &[room.as_bytes(), id]),
    ]
}

pub(super) async fn install(
    conn: &mut SqliteConnection,
    room: &str,
    checked: &Checked,
    headers: RestartHeaders,
) -> anyhow::Result<()> {
    let state = checked.verified.state();
    sqlx::query("INSERT INTO restart_access(room,previous,authority) VALUES(?,?,?)")
        .bind(room)
        .bind(serde_json::to_vec(&state.position.group)?)
        .bind(serde_json::to_vec(&state.authority)?)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO restart_holdings(room,holding)
        SELECT c.room_id,o.holding FROM channels c JOIN channel_owners o ON o.channel=c.id
        WHERE c.room_id=? AND o.active",
    )
    .bind(room)
    .execute(&mut *conn)
    .await?;
    for (who, scope) in checked.verified.coverage().exclusions() {
        let n = if scope == Scope::Account { 3 } else { 2 };
        for d in &exclusions(room, who)[..n] {
            sqlx::query("INSERT OR IGNORE INTO restart_exclusions(room,fingerprint) VALUES(?,?)")
                .bind(room)
                .bind(d.0.as_slice())
                .execute(&mut *conn)
                .await?;
        }
    }
    sqlx::query("INSERT INTO restart_headers(room,epoch,headers,snapshot) VALUES(?,1,?,?)")
        .bind(room)
        .bind(serde_json::to_vec(&headers)?)
        .bind(state.snapshot.0.as_slice())
        .execute(conn)
        .await?;
    Ok(())
}

pub(super) async fn excluded(
    conn: &mut SqliteConnection,
    room: &str,
    who: &Device,
) -> anyhow::Result<bool> {
    let [key, device, account] = exclusions(room, who);
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM restart_exclusions
        WHERE room=? AND fingerprint IN (?,?,?))",
    )
    .bind(room)
    .bind(key.0.as_slice())
    .bind(device.0.as_slice())
    .bind(account.0.as_slice())
    .fetch_one(conn)
    .await?)
}

struct Access {
    live: Live,
    previous: Group,
    authority: Authority,
    accepted: Attempt,
    receipt: Digest,
    result: Event,
}

impl Access {
    async fn load(
        conn: &mut SqliteConnection,
        session: &Session,
        room: &str,
    ) -> anyhow::Result<Option<Self>> {
        let Some(row) = sqlx::query(
            "SELECT a.previous,a.authority,r.result
            FROM restart_access a JOIN public_heads p USING(room)
            JOIN channels c ON c.room_id=a.room
            JOIN restart_receipts r ON r.channel=c.id AND r.generation=p.generation
            WHERE a.room=?",
        )
        .bind(room)
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(None);
        };
        let previous: Group = serde_json::from_slice(row.try_get("previous")?)?;
        let authority: Authority = serde_json::from_slice(row.try_get("authority")?)?;
        let bound = &session.binding().challenge;
        if bound.hub != authority.channel.host
            || (bound.room != room && bound.room != previous.room)
        {
            return Ok(None);
        }
        let Some(live) = Live::load(conn, room).await? else {
            return Ok(None);
        };
        let (accepted, _, result): (Attempt, Digest, Event) =
            serde_json::from_slice(row.try_get("result")?)?;
        let Event::Restarted { receipt, .. } = &result else {
            return Ok(None);
        };
        ensure!(
            live.at.group == accepted.group
                && authority.channel == live.head.channel
                && previous.generation.checked_add(1) == Some(accepted.group.generation)
                && authority.revision == accepted.control_revision,
            "Conflicting restart history"
        );
        Ok(Some(Self {
            live,
            previous,
            authority,
            accepted,
            receipt: receipt.digest(),
            result,
        }))
    }

    fn room(&self) -> &str {
        &self.accepted.group.room
    }

    async fn listed(conn: &mut SqliteConnection, who: &Device) -> anyhow::Result<bool> {
        let Some(list) = lists::for_account(conn, &who.account).await? else {
            return Ok(false);
        };
        Ok(list
            .open(&who.account.identity)
            .is_some_and(|l| l.address == who.account.address && l.has(&who.id, &who.key)))
    }

    /// The signed proof describes a place at the frozen authority, while
    /// permission to deliver always depends on current access as well.
    async fn recipient(
        &self,
        conn: &mut SqliteConnection,
        who: &Device,
    ) -> anyhow::Result<Option<Place>> {
        let room = self.room();
        if !activate::entitled(conn, &self.live, who).await? {
            return Ok(None);
        }
        let Some(place) = places::continuing(conn, room, &self.authority, &who.account).await?
        else {
            return Ok(None);
        };
        if !Self::listed(conn, who).await? {
            return Ok(None);
        }
        // Joining again after this start does not grant review access to
        // a prior generation. An Owner must still hold the same assignment.
        let before:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM channels c
            JOIN account_places p ON c.id=p.channel WHERE c.room_id=? AND p.lifetime=? AND p.identity=?
            AND p.revision<=?)")
            .bind(room).bind(who.account.incarnation.0.as_slice()).bind(who.account.identity.as_slice())
            .bind(i64::try_from(self.authority.revision)?).fetch_one(&mut *conn).await?;
        if let hermod_proto::restart::Basis::Owner { assignment, .. } = &place.basis {
            if !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM restart_holdings WHERE room=? AND holding=?)",
            )
            .bind(room)
            .bind(assignment.holding.0.as_slice())
            .fetch_one(conn)
            .await?
            {
                return Ok(None);
            }
        } else if !before {
            return Ok(None);
        }
        Ok(Some(place))
    }
}

impl Access {
    async fn retained(
        &self,
        conn: &mut SqliteConnection,
    ) -> anyhow::Result<Option<(RestartHeaders, Id)>> {
        if self.live.at.epoch > REPLAY_COMMITS as u64 {
            return Ok(None);
        }
        let cutoff = now().saturating_sub(i64::try_from(REPLAY_DAYS)? * 86400);
        let Some(row) = sqlx::query(
            "SELECT h.headers,h.snapshot FROM restart_headers h
            JOIN group_replay g USING(room,epoch) WHERE h.room=? AND g.accepted>?",
        )
        .bind(self.room())
        .bind(cutoff)
        .fetch_optional(conn)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some((
            serde_json::from_slice(row.try_get("headers")?)?,
            Id(row.try_get::<&[u8], _>("snapshot")?.try_into()?),
        )))
    }

    async fn part(
        &self,
        conn: &mut SqliteConnection,
        m: &Manifest,
        i: u8,
    ) -> anyhow::Result<Option<Event>> {
        if m.object != Object::RestartEvidence
            || m.scope != self.accepted
            || !m.valid()
            || i >= m.count
        {
            return Ok(None);
        }
        let Some((header, snapshot)) = self.retained(conn).await? else {
            return Ok(None);
        };
        if m.transfer != (Transfer::Fetch { snapshot }) {
            return Ok(None);
        }
        let Some(start) = header.request.open(&header.starter.key) else {
            return Ok(None);
        };
        let mut signed = m.clone();
        signed.transfer = Transfer::Submit;
        if !start.create.valid() || !start.create.objects.contains(&signed) {
            return Ok(None);
        }
        let Some(sealed) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT sealed FROM restart_evidence WHERE room=? AND object=?",
        )
        .bind(self.room())
        .bind(m.digest.0.as_slice())
        .fetch_optional(conn)
        .await?
        else {
            return Ok(None);
        };
        ensure!(m.matches(&sealed), "Damaged restart evidence");
        Ok(sealed
            .chunks(TREE_PART)
            .nth(usize::from(i))
            .map(|bytes| Event::Part {
                part: Part {
                    manifest: m.clone(),
                    index: i,
                    bytes: bytes.to_vec(),
                },
            }))
    }

    async fn responder<'a>(
        &'a self,
        conn: &mut SqliteConnection,
        session: &Session,
    ) -> anyhow::Result<Option<&'a Admission>> {
        let Some(person) = self.live.member(session) else {
            return Ok(None);
        };
        if self.live.held(conn).await?
            || !self.authority.private
            || !Self::listed(conn, &device(session)?).await?
            || !activate::entitled(conn, &self.live, &device(session)?).await?
        {
            return Ok(None);
        }
        Ok(Some(person))
    }

    fn request(&self, r: &Signed<RestartKeyRequest>, d: &Device) -> Option<RestartKeyRequest> {
        if !self.authority.private {
            return None;
        }
        r.recipient(
            d,
            &self.authority.channel,
            &self.live.at.group,
            self.receipt,
            now(),
        )
    }

    // The device signature names an exact head. A stale grant cannot
    // authorize any page, even for a sender still present in the tree.
    async fn current_grant(
        &self,
        conn: &mut SqliteConnection,
        request: &Signed<RestartKeyRequest>,
        recipient: &RestartKeyRequest,
        grant: &Signed<RestartKeyGrant>,
    ) -> anyhow::Result<bool> {
        let Some(sender) = grant.grant_locator() else {
            return Ok(false);
        };
        if !self.live.places.contains(&sender)
            || !Self::listed(conn, &Device::from(&sender)).await?
            || grant
                .grant(&sender, request, recipient, now())
                .is_none_or(|g| g.head != self.live.signed.digest())
            || self.live.held(conn).await?
        {
            return Ok(false);
        }
        activate::entitled(conn, &self.live, &Device::from(&sender)).await
    }

    async fn issue(
        &self,
        conn: &mut SqliteConnection,
        who: &Device,
        r: &Signed<RestartKeyRequest>,
    ) -> anyhow::Result<Option<Event>> {
        let Some(req) = self.request(r, who) else {
            return Ok(None);
        };
        let peer = serde_json::to_vec(who)?;
        let digest = r.digest();
        let row = sqlx::query(
            "SELECT request,grant_record FROM restart_requests
            WHERE room=? AND recipient=? AND expires>?",
        )
        .bind(self.room())
        .bind(&peer)
        .bind(now())
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(row) = row {
            let prior: Signed<RestartKeyRequest> = serde_json::from_slice(row.try_get("request")?)?;
            let saved = row.try_get::<Option<&[u8]>, _>("grant_record")?;
            if prior == *r {
                let Some(bytes) = saved else {
                    return Ok(Some(Event::Received { request: digest }));
                };
                let grant: Signed<RestartKeyGrant> = serde_json::from_slice(bytes)?;
                if self.live.held(conn).await? {
                    return Ok(None);
                }
                if self.current_grant(conn, r, &req, &grant).await? {
                    return Ok(Some(Event::RestartKeyGranted { grant }));
                }
            } else {
                let old = prior.open(&who.key).context("Invalid prior request")?;
                // A retry for evidence cannot displace a room request.
                // The two phases can legitimately start in one second.
                let advanced = old.purpose == Purpose::Evidence
                    && req.purpose == Purpose::Room
                    && saved.is_some();
                if req.issued < old.issued
                    || (req.issued == old.issued && !advanced)
                    || req.hpke == old.hpke
                    || req.challenge == old.challenge
                {
                    return Ok(None);
                }
            }
        }
        sqlx::query("INSERT INTO restart_requests(room,recipient,digest,request,expires) VALUES(?,?,?,?,?)
            ON CONFLICT(room,recipient) DO UPDATE SET digest=excluded.digest,request=excluded.request,
            expires=excluded.expires,grant_record=NULL")
            .bind(self.room()).bind(peer).bind(digest.0.as_slice()).bind(serde_json::to_vec(r)?)
            .bind(req.expires).execute(conn).await?;
        Ok(Some(Event::Received { request: digest }))
    }
}

impl Access {
    async fn next(
        &self,
        conn: &mut SqliteConnection,
        session: &Session,
        signer: &SigningKey,
        after: Option<Digest>,
    ) -> anyhow::Result<Option<Event>> {
        if self.responder(conn, session).await?.is_none() {
            return Ok(None);
        }
        let mut cursor = after.map(|d| d.0.to_vec()).unwrap_or_default();
        loop {
            let Some(row) = sqlx::query(
                "SELECT digest,request,recipient FROM restart_requests WHERE room=? AND digest>?
                AND expires>? AND grant_record IS NULL ORDER BY digest LIMIT 1",
            )
            .bind(self.room())
            .bind(&cursor)
            .bind(now())
            .fetch_optional(&mut *conn)
            .await?
            else {
                return Ok(None);
            };
            cursor = row.try_get("digest")?;
            let request: Signed<RestartKeyRequest> =
                serde_json::from_slice(row.try_get("request")?)?;
            let recipient: Device = serde_json::from_slice(row.try_get("recipient")?)?;
            let Some(place) = self.recipient(conn, &recipient).await? else {
                continue;
            };
            if request.digest().0.as_slice() != cursor
                || self.request(&request, &recipient).is_none()
            {
                continue;
            }
            return Ok(Some(Event::RestartKeyRequested {
                request,
                recipient,
                place: Signed::sign(&place, signer).context("Invalid grant recipient")?,
            }));
        }
    }
}

pub(super) async fn succession(
    conn: &mut SqliteConnection,
    session: &Session,
    request: &Signed<hermod_proto::control::succession::delivery::Lookup>,
    signer: &SigningKey,
) -> anyhow::Result<Option<Event>> {
    use hermod_proto::control::succession::delivery::Delivery;
    let binding = session.binding();
    let Some(q) = request.lookup(binding, now()) else {
        return Ok(None);
    };
    let who = device(session)?;
    let (room, ceiling) = if let Some(receipt) = q.receipt {
        let Some(room) =
            sqlx::query_scalar::<_, String>("SELECT room FROM restart_access WHERE previous=?")
                .bind(serde_json::to_vec(&q.group)?)
                .fetch_optional(&mut *conn)
                .await?
        else {
            return Ok(None);
        };
        let Some(access) = Access::load(conn, session, &room).await? else {
            return Ok(None);
        };
        if !access.authority.private
            || access.previous != q.group
            || access.authority.channel != q.channel
            || access.receipt != receipt
            || access.recipient(conn, &who).await?.is_none()
            || access.retained(conn).await?.is_none()
        {
            return Ok(None);
        }
        (room, access.authority.revision)
    } else {
        let Some(live) = Live::load(conn, &q.group.room).await? else {
            return Ok(None);
        };
        if live.at.group != q.group
            || live.head.channel != q.channel
            || !activate::entitled(conn, &live, &who).await?
        {
            return Ok(None);
        }
        (q.group.room.clone(), live.at.control_revision)
    };
    let Some(page) =
        crate::db::succession::continuation(conn, &room, &who.account, &q, ceiling).await?
    else {
        return Ok(None);
    };
    let ciphertext = hermod_mls::succession::seal_continuation(request, binding, now(), &page)?;
    let delivery = Signed::sign(&Delivery::new(request, &ciphertext), signer)
        .context("Invalid succession reply")?;
    let event = Event::Succession {
        delivery,
        ciphertext,
    };
    Ok((serde_json::to_vec(&event)?.len() <= hermod_proto::MAX_FRAME - 1024).then_some(event))
}

pub(super) fn handles(ask: &Request) -> bool {
    matches!(
        ask,
        Request::RestartFollow { .. }
            | Request::RestartProof { .. }
            | Request::NextRestartKey { .. }
            | Request::RestartKey { .. }
    ) || matches!(ask,Request::Fetch{manifest,..} if manifest.object==Object::RestartEvidence && manifest.scope.base==0)
}

pub(super) async fn answer(
    conn: &mut SqliteConnection,
    session: &Session,
    ask: &Request,
    signer: &SigningKey,
) -> anyhow::Result<Option<Event>> {
    let who = device(session)?;
    let bound = &session.binding().challenge;
    let room = match ask {
        Request::RestartFollow { channel, previous }
            if bound.room == previous.room && bound.hub == channel.host =>
        {
            let Some(room) =
                sqlx::query_scalar::<_, String>("SELECT room FROM restart_access WHERE previous=?")
                    .bind(serde_json::to_vec(&previous)?)
                    .fetch_optional(&mut *conn)
                    .await?
            else {
                return Ok(None);
            };
            room
        }
        Request::RestartProof { attempt, .. } => attempt.group.room.clone(),
        Request::RestartKey { request } => {
            let Some(r) = request.open(&who.key) else {
                return Ok(None);
            };
            r.group.room
        }
        Request::NextRestartKey { .. } => bound.room.clone(),
        Request::Fetch { manifest, .. } => manifest.scope.group.room.clone(),
        _ => return Ok(None),
    };
    let Some(access) = Access::load(conn, session, &room).await? else {
        return Ok(None);
    };
    if let Request::NextRestartKey { position, after } = ask {
        if *position != access.live.at || access.retained(conn).await?.is_none() {
            return Ok(None);
        }
        return access.next(conn, session, signer, *after).await;
    }
    let Some(place) = access.recipient(conn, &who).await? else {
        return Ok(None);
    };
    match ask {
        Request::RestartFollow { channel, previous }
            if *previous == access.previous && *channel == access.authority.channel =>
        {
            Ok(Some(access.result))
        }
        Request::RestartProof { attempt, anchor }
            if *attempt == access.accepted
                && anchor.matches(&bound.hub, attempt)
                && anchor.receipt.digest() == access.receipt
                && anchor.previous.channel == access.authority.channel
                && anchor.previous.attempt.group == access.previous =>
        {
            let Some((mut headers, _)) = access.retained(conn).await? else {
                return Ok(None);
            };
            match (headers.control.as_deref_mut(), &anchor.pin) {
                (Some(control), Some(pin)) if access.authority.private => {
                    if control.from_pin(pin).is_none() {
                        return Ok(None);
                    }
                }
                (None, None) if !access.authority.private => {}
                _ => return Ok(None),
            }
            let event = Event::RestartProof {
                headers: Box::new(headers),
                recipient: Signed::sign(&place, signer).context("Invalid proof place")?,
            };
            // Leave room for both the device and single-recipient link envelopes.
            Ok(
                (serde_json::to_vec(&event)?.len() <= hermod_proto::MAX_FRAME - 1024)
                    .then_some(event),
            )
        }
        Request::Fetch { manifest, index } => access.part(conn, manifest, *index).await,
        Request::RestartKey { request } if access.retained(conn).await?.is_some() => {
            access.issue(conn, &who, request).await
        }
        _ => Ok(None),
    }
}

pub(in crate::db) async fn grant(
    conn: &mut SqliteConnection,
    session: &Session,
    attempt: &Attempt,
    grant: &Signed<RestartKeyGrant>,
) -> anyhow::Result<Option<Event>> {
    let room = &session.binding().challenge.room;
    let Some(access) = Access::load(conn, session, room).await? else {
        return Ok(None);
    };
    if attempt.operation != Operation::Control
        || !access.live.at.matches(attempt)
        || access.retained(conn).await?.is_none()
    {
        return Ok(None);
    }
    let Some(by) = access.responder(conn, session).await? else {
        return Ok(None);
    };
    let Some(body) = grant.open(&by.device_key) else {
        return Ok(None);
    };
    let Some(row)=sqlx::query("SELECT recipient,request,grant_record FROM restart_requests WHERE room=? AND digest=? AND expires>?")
        .bind(room).bind(body.request.0.as_slice()).bind(now()).fetch_optional(&mut *conn).await? else{return Ok(None)};
    let who: Device = serde_json::from_slice(row.try_get("recipient")?)?;
    let request: Signed<RestartKeyRequest> = serde_json::from_slice(row.try_get("request")?)?;
    let Some(r) = access.request(&request, &who) else {
        return Ok(None);
    };
    if grant
        .grant(by, &request, &r, now())
        .is_none_or(|g| g.head != access.live.signed.digest())
        || access.recipient(conn, &who).await?.is_none()
    {
        return Ok(None);
    }
    let bytes = serde_json::to_vec(grant)?;
    if let Some(saved) = row.try_get::<Option<&[u8]>, _>("grant_record")? {
        if saved != bytes {
            return Ok(None);
        }
    } else {
        sqlx::query("UPDATE restart_requests SET grant_record=? WHERE room=? AND digest=?")
            .bind(bytes)
            .bind(room)
            .bind(body.request.0.as_slice())
            .execute(conn)
            .await?;
    }
    Ok(Some(Event::Received {
        request: grant.digest(),
    }))
}
