//! Contact consent outlives the device roster. A pending room reveals
//! only the starter. Serialize confirmation with both accounts' erasure.
use super::{live::Live, *};
use crate::{
    AppState,
    db::{across, generations, standing::Issuer},
    federation::keys,
    history::now,
};
use hermod_proto::{
    binding::Account,
    contact::{Agreement, Confirmation, Confirmed, End, Ending, Pair},
    control::{
        AccountStanding, Issuance,
        settlement::{ChannelNotice, MemberNotice},
    },
    split_address,
    wire::Request,
};

/// Resolve a live local account without returning a closed or disabled
/// account through the directory. A fenced account cannot make a new pair.
async fn current(conn: &mut SqliteConnection, who: &Account, host: &str) -> anyhow::Result<bool> {
    Ok(who.at_home(host)
        && authority::principal(conn, &who.address, host)
            .await?
            .as_ref()
            == Some(who)
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM account_lifetimes a
            JOIN users u ON u.id=a.account WHERE a.incarnation=? AND NOT a.fenced
            AND NOT u.disabled AND u.suspended_until<=unixepoch())",
        )
        .bind(who.incarnation.0.as_slice())
        .fetch_one(conn)
        .await?)
}

pub(super) async fn start(
    conn: &mut SqliteConnection,
    head: &Head,
    places: &[Admission],
) -> anyhow::Result<bool> {
    let room = &head.actor.group.room;
    if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM channels WHERE room_id=?)")
        .bind(room)
        .fetch_one(&mut *conn)
        .await?
    {
        return Ok(true);
    }
    let creator = &head.actor.account;
    if !current(conn, creator, &head.channel.host).await?
        || !places.iter().any(|p| &p.account == creator)
    {
        return Ok(false);
    }
    // Even after an adoption, nobody can send until the other lifetime
    // independently consents. Check *all* adopted leaves on confirmation.
    sqlx::query("INSERT INTO contact_rooms(room,inviter,creator) VALUES(?,?,?)")
        .bind(room)
        .bind(creator.incarnation.0.as_slice())
        .bind(serde_json::to_vec(creator)?)
        .execute(conn)
        .await?;
    Ok(true)
}

struct Contact {
    creator: Account,
    active: Option<(Pair, Confirmed)>,
}

impl Contact {
    async fn read(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<Option<Self>> {
        let Some(r) = sqlx::query(
            "SELECT creator,inviter,recipient,confirmation,signer FROM contact_rooms WHERE room=?",
        )
        .bind(room)
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(None);
        };
        let creator: Account = serde_json::from_slice(r.try_get("creator")?)?;
        ensure!(
            r.try_get::<&[u8], _>("inviter")? == creator.incarnation.0,
            "Invalid contact creator"
        );
        let active = if let Some(bytes) = r.try_get::<Option<&[u8]>, _>("confirmation")? {
            let confirmed: Confirmed = serde_json::from_slice(bytes)?;
            let pair = confirmed
                .agreement
                .invitation
                .open(&creator.identity)
                .context("Invalid contact invitation")?;
            let key = signing_key(conn, r.try_get("signer")?)
                .await?
                .context("Unknown contact signer")?;
            ensure!(
                pair.room == room
                    && pair.inviter == creator
                    && r.try_get::<&[u8], _>("recipient")? == pair.recipient.incarnation.0
                    && confirmed.verified(&pair, &key.origin(&pair.channel.host), now()),
                "Invalid contact confirmation"
            );
            Some((pair, confirmed))
        } else {
            None
        };
        Ok(Some(Self { creator, active }))
    }

    fn includes(&self, account: &Account) -> bool {
        self.creator == *account
            || self
                .active
                .as_ref()
                .is_some_and(|(p, _)| p.recipient == *account)
    }
}

pub(super) async fn access(
    conn: &mut SqliteConnection,
    actor: &Account,
    channel: &Channel,
    a: &Attempt,
) -> anyhow::Result<bool> {
    if matches!(a.operation, Operation::Create | Operation::Adopt) {
        return Ok(actor.at_home(&channel.host));
    }
    let Some(room) = Contact::read(conn, &a.group.room).await? else {
        return Ok(false);
    };
    Ok(room.includes(actor)
        && match room.active {
            Some((pair, _)) => pair.channel == *channel && pair.generation == a.group.generation,
            None => a.operation != Operation::Join,
        })
}

pub(super) async fn pending(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM contact_rooms WHERE room=? AND confirmation IS NULL)",
    )
    .bind(room)
    .fetch_one(conn)
    .await?)
}

pub(in crate::db) async fn authorized(
    conn: &mut SqliteConnection,
    room: &str,
    user: i64,
    session: Option<&Session>,
) -> anyhow::Result<bool> {
    let Some(contact) = Contact::read(conn, room).await? else {
        return Ok(true);
    };
    let Some(session) = session.filter(|s| s.binding().challenge.room == room) else {
        return Ok(false);
    };
    Ok(contact.includes(&session.binding().challenge.account)
        && directory(conn, user, session).await?.is_some())
}

impl Db {
    /// A room key alone gives no access to a confirmed pair. A recipient
    /// can submit the two signatures over a bound session before opening.
    pub(crate) async fn can_open_contact(
        &self,
        room: &str,
        user: i64,
        session: Option<&Session>,
    ) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        authorized(&mut tx, room, user, session).await
    }

    pub(crate) async fn contact_identity(
        &self,
        address: &str,
        host: &str,
    ) -> anyhow::Result<Option<Event>> {
        let mut tx = self.pool.begin().await?;
        let Some(account) = authority::principal(&mut tx, address, host).await? else {
            return Ok(None);
        };
        Ok(current(&mut tx, &account, host)
            .await?
            .then_some(Event::ContactIdentity { account }))
    }
}

impl AppState {
    pub(crate) async fn contact(
        &self,
        user: i64,
        session: &Session,
        ask: &Request,
    ) -> anyhow::Result<Option<Event>> {
        let ch = &session.binding().challenge;
        let host = &self.config.domain;
        if ch.hub != *host || (user < 0) != (ch.home != *host) || !ch.account.at_home(&ch.home) {
            return Ok(None);
        }
        let at = now();
        let (id, signer) = keys::signing_key(&self.db, &self.config.federation, at).await?;
        let mut tx = self.db.begin_write().await?;
        if directory(&mut tx, user, session).await?.is_none() {
            return Ok(None);
        }
        let Some(contact) = Contact::read(&mut tx, &ch.room).await? else {
            return Ok(None);
        };
        let Some(live) = Live::load(&mut tx, &ch.room).await? else {
            return Ok(None);
        };
        if let Some((pair, confirmed)) = contact.active {
            let exact = match ask {
                Request::ContactStatus { invitation } => {
                    confirmed.agreement.invitation.digest() == *invitation
                }
                Request::ConfirmContact { agreement } => {
                    ch.account == pair.recipient && confirmed.agreement == **agreement
                }
                _ => false,
            };
            return Ok((exact
                && pair.other(&ch.account).is_some()
                && pair.channel == live.head.channel
                && pair.generation == live.at.group.generation)
                .then(|| Event::ContactConfirmed {
                    confirmed: Box::new(confirmed),
                }));
        }
        let Request::ConfirmContact { agreement } = ask else {
            return Ok(None);
        };
        let expected = Pair {
            channel: live.head.channel.clone(),
            room: ch.room.clone(),
            generation: live.at.group.generation,
            inviter: contact.creator,
            recipient: ch.account.clone(),
        };
        // The authenticated home commits the closure route before forwarding
        // either signature. directory above checked that same lifetime, login
        // and signed list under the writer that will record the confirmation.
        if !agreement.matches(&expected)
            || !current(&mut tx, &expected.inviter, host).await?
            || (user >= 0 && !current(&mut tx, &expected.recipient, host).await?)
            || live
                .places
                .iter()
                .any(|a| expected.other(&a.account).is_none())
        {
            return Ok(None);
        }
        let Some(key) = signing_key(&mut tx, &id).await? else {
            return Ok(None);
        };
        let issuer = Issuance {
            domain: host.clone(),
            generation: key.generation,
            key: id.clone(),
            at,
        };
        let receipt = Signed::sign(
            &Confirmation {
                issuer,
                acceptance: agreement.acceptance.digest(),
            },
            &signer,
        )
        .context("Cannot sign contact confirmation")?;
        let confirmed = Confirmed {
            agreement: Agreement::clone(agreement),
            receipt,
        };
        ensure!(
            confirmed.verified(&expected, &key.origin(host), at),
            "Invalid contact signing key"
        );
        let done = sqlx::query(
            "UPDATE contact_rooms SET recipient=?,confirmation=?,signer=?
            WHERE room=? AND recipient IS NULL",
        )
        .bind(ch.account.incarnation.0.as_slice())
        .bind(serde_json::to_vec(&confirmed)?)
        .bind(id)
        .bind(&ch.room)
        .execute(&mut *tx)
        .await?;
        ensure!(done.rows_affected() == 1, "Contact changed");
        tx.commit().await?;
        Ok(Some(Event::ContactConfirmed {
            confirmed: Box::new(confirmed),
        }))
    }
}

/// End contacts before scanning continuing groups for individual
/// removals. This also finds a confirmed peer that never joined MLS.
pub(super) async fn close(
    conn: &mut SqliteConnection,
    who: &Account,
    closure: &Signed<AccountStanding>,
    issuer: &Issuer<'_>,
    permits: &permits::Permits,
) -> anyhow::Result<Vec<String>> {
    let rooms = sqlx::query_scalar::<_, String>(
        "SELECT room FROM contact_rooms WHERE inviter=?1 OR recipient=?1 ORDER BY room",
    )
    .bind(who.incarnation.0.as_slice())
    .fetch_all(&mut *conn)
    .await?;
    for room in &rooms {
        let contact = Contact::read(conn, room)
            .await?
            .context("Missing contact")?;
        ensure!(contact.includes(who), "Wrong contact lifetime");
        if let Some((pair, confirmed)) = contact.active {
            let peer = pair.other(who).context("Missing contact peer")?;
            let home = split_address(&peer.address)
                .1
                .context("Missing peer home")?;
            let invitation = confirmed.agreement.invitation.digest();
            let id = Id::fresh();
            let key = signing_key(conn, issuer.id)
                .await?
                .context("Missing host key")?;
            let signing = Issuance {
                domain: issuer.domain.into(),
                generation: key.generation,
                key: issuer.id.into(),
                at: issuer.now,
            };
            ensure!(
                pair.channel.host == issuer.domain
                    && key.origin(issuer.domain).issued(&signing, issuer.now),
                "Invalid contact host"
            );
            let ending = Signed::sign(
                &Ending {
                    issuer: signing,
                    invitation,
                    closure: closure.digest(),
                    notice: id,
                },
                issuer.signer,
            )
            .context("Cannot sign contact ending")?;
            let proof = End {
                ending,
                closure: closure.clone(),
            };
            let notice = MemberNotice {
                id,
                channel: pair.channel.clone(),
                revision: pair.generation,
                change: ChannelNotice::ContactEnded {
                    proof: Box::new(proof),
                },
            };
            // A full invitation digest separates this delivery from
            // channel notices even if a client reused a creation nonce.
            sqlx::query("INSERT INTO member_notices(notice,creation,revision,lifetime,identity,address,home,local,body)
                VALUES(?,?,?,?,?,?,?,?,?)")
                .bind(id.0.as_slice()).bind(invitation.0.as_slice()).bind(i64::try_from(pair.generation)?)
                .bind(peer.incarnation.0.as_slice()).bind(peer.identity.as_slice())
                .bind(&peer.address).bind(home).bind(home==issuer.domain).bind(serde_json::to_vec(&notice)?)
                .execute(&mut *conn).await?;
        }
        permits.pause(room);
        generations::end(conn, room).await?;
        across::finish_followers(conn, room).await?;
    }
    Ok(rooms)
}
