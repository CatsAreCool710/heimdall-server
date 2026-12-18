//! Only the account's own home can resolve a pre-cutover credential.
//! A later directory entry, even with an identical key, is insufficient.
use super::*;
use hermod_proto::{
    binding::{Account, CutoverMember},
    control::Standing,
    federation::CutoverAccount,
    keys::SignedDeviceList,
};

/// Current login authorization and historical membership are distinct.
/// Resolve against a home answer scoped to this waiting room, then
/// independently require the exact list or terminal event in the writer.
pub(super) async fn resolve(
    conn: &mut SqliteConnection,
    room: &str,
    address: &str,
    identity: [u8; 32],
    host: &str,
) -> anyhow::Result<Option<Account>> {
    let Some(home) = hermod_proto::split_address(address).1 else {
        return Ok(None);
    };
    if home == host {
        return terminal::at_cutover(conn, address, identity, host).await;
    }
    let Some(lifetime) = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT b.lifetime FROM adoption_bindings b JOIN room_generations g USING(room)
         WHERE b.room=? AND b.address=? AND b.identity=? AND g.phase='awaiting'",
    )
    .bind(room)
    .bind(address)
    .bind(identity.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let account = Account {
        address: address.to_owned(),
        identity,
        incarnation: Id(lifetime.as_slice().try_into()?),
    };
    Ok(account.at_home(home).then_some(account))
}

impl Db {
    /// The authenticated host has stopped asking about the frozen
    /// generation. This can only end its own lookup permission.
    pub(crate) async fn finish_prior_follow(&self, room: &str, hub: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM adoption_follows WHERE room=? AND hub=?")
            .bind(room)
            .bind(hub)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// This endpoint runs at the home, after HTTP signature verification.
    /// It never checks a caller-selected identity by name alone.
    pub(crate) async fn prior_member(
        &self,
        home: &str,
        hub: &str,
        member: &CutoverMember,
    ) -> anyhow::Result<Option<CutoverAccount>> {
        if member.home() != Some(home) || hub == home {
            return Ok(None);
        }
        let mut tx = self.pool.begin().await?;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM adoption_follows WHERE room=? AND hub=?)",
        )
        .bind(&member.room)
        .bind(hub)
        .fetch_one(&mut *tx)
        .await?
        {
            return Ok(None);
        }
        let identity = member.membership.identity_key.as_slice().try_into()?;
        let Some(account) =
            terminal::at_cutover(&mut tx, &member.membership.cert.address, identity, home).await?
        else {
            return Ok(None);
        };
        let visible = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(
            SELECT 1 FROM account_lifetimes a JOIN users u ON u.id=a.account
            WHERE a.incarnation=?1 AND NOT u.local_only AND NOT u.pending
            UNION ALL SELECT 1 FROM closed_lifetimes WHERE lifetime=?1 AND NOT local)",
        )
        .bind(account.incarnation.0.as_slice())
        .fetch_one(&mut *tx)
        .await?;
        if !visible {
            return Ok(None);
        }
        let ending = match terminal::recorded(&mut tx, &account, Some(home)).await? {
            Some((e, _)) => match e.source {
                hermod_proto::proposed::Cause::Closed { event }
                | hermod_proto::proposed::Cause::Retired { event } => Some(event),
                _ => return Ok(None),
            },
            None => None,
        };
        Ok(Some(CutoverAccount {
            request: member.reference(),
            account,
            ending,
        }))
    }

    pub(crate) async fn resolving(
        &self,
        user: i64,
        session: &Session,
        member: &CutoverMember,
    ) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let b = session.binding();
        if b.challenge.room != member.room || directory(&mut tx, user, session).await?.is_none() {
            return Ok(false);
        }
        let Some(frozen) = super::super::generations::awaiting(&mut tx, &member.room).await? else {
            return Ok(false);
        };
        Ok(frozen.opened.is_some()
            && b.opening.as_ref().is_some_and(|p| p.epoch == frozen.epoch)
            && existing_open(&mut tx, session, &frozen).await?)
    }

    pub(crate) async fn local_adoption(
        &self,
        host: &str,
        member: &CutoverMember,
    ) -> anyhow::Result<Option<Account>> {
        if member.home() != Some(host) {
            return Ok(None);
        }
        terminal::at_cutover(
            &mut *self.pool.acquire().await?,
            &member.membership.cert.address,
            member.membership.identity_key.as_slice().try_into()?,
            host,
        )
        .await
    }
}

// Preserve a terminal fact learned before the first directory read.
// If the account has a live route, the ordinary delivery must settle
// it first, including its other rooms. Never bypass that transaction.
async fn ending(
    conn: &mut SqliteConnection,
    home: &str,
    who: &Account,
    event: &Signed<hermod_proto::control::AccountStanding>,
    keys: &[ServerKey],
) -> anyhow::Result<bool> {
    let now = crate::history::now();
    let Some(value) = keys.iter().find_map(|k| {
        event
            .open(&k.key)
            .filter(|v| k.origin(home).issued(&v.issuer, now))
    }) else {
        return Ok(false);
    };
    if value.account != *who
        || value.sequence == 0
        || (value.standing != Standing::Closed && value.retirement().is_none())
    {
        return Ok(false);
    }
    let lifetime = who.incarnation.0.as_slice();
    if sqlx::query_scalar::<_,bool>(
        "SELECT EXISTS(SELECT 1 FROM account_lifetimes WHERE incarnation=?1)
        OR EXISTS(SELECT 1 FROM closed_lifetimes WHERE lifetime=?1)
        OR EXISTS(SELECT 1 FROM remote_device_lists WHERE lifetime=?1 AND (address<>?2 OR identity=?3 OR ?4))
        OR EXISTS(SELECT 1 FROM remote_endings WHERE lifetime=?1 AND address<>?2)")
        .bind(lifetime).bind(&who.address).bind(who.identity.as_slice()).bind(value.standing==Standing::Closed).fetch_one(&mut *conn).await? {
        return Ok(false)
    }
    let generation = i64::try_from(value.issuer.generation)?;
    let key = super::super::delivery::history(conn, home, generation).await?;
    if event.open(&key.key).as_ref() != Some(&value) || !key.origin(home).issued(&value.issuer, now)
    {
        return Ok(false);
    }
    sqlx::query("INSERT INTO remote_endings(lifetime,identity,address,home,generation,event,signed,closed,recorded,final_list)
        VALUES(?,?,?,?,?,?,?,?,?,NULL) ON CONFLICT DO NOTHING")
        .bind(lifetime).bind(who.identity.as_slice()).bind(&who.address).bind(home)
        .bind(generation).bind(value.event.0.as_slice()).bind(serde_json::to_vec(event)?)
        .bind(value.standing==Standing::Closed).bind(now).execute(&mut *conn).await?;
    Ok(terminal::recorded(conn, who, None)
        .await?
        .is_some_and(|(_, v)| v == value))
}

impl Db {
    /// Check the answer outside the public directory cache. On every
    /// retry an established mapping must agree even after a name reuse.
    pub(crate) async fn bind_prior(
        &self,
        member: &CutoverMember,
        answer: &CutoverAccount,
        list: Option<&SignedDeviceList>,
        keys: &[ServerKey],
    ) -> anyhow::Result<bool> {
        let Some(home) = member.home() else {
            return Ok(false);
        };
        let who = &answer.account;
        if answer.request != member.reference() || !member.matches(who) {
            return Ok(false);
        }
        let mut tx = self.begin_write().await?;
        let room = &member.room;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM room_generations g JOIN room_followers f USING(room)
              WHERE g.room=? AND g.phase='awaiting' AND f.domain=?
              AND NOT EXISTS(SELECT 1 FROM channels WHERE room_id=g.room AND local))",
        )
        .bind(room)
        .bind(home)
        .fetch_one(&mut *tx)
        .await?
        {
            return Ok(false);
        }
        let accepted = match (&answer.ending, list) {
            (Some(event), None) => ending(&mut tx, home, who, event, keys).await?,
            (None, Some(current)) => {
                lists::remote(&mut tx, home, who, current, &self.permits).await?
            }
            _ => false,
        };
        if !accepted {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO adoption_bindings(room,address,identity,lifetime) VALUES(?,?,?,?)
            ON CONFLICT DO NOTHING",
        )
        .bind(room)
        .bind(&who.address)
        .bind(who.identity.as_slice())
        .bind(who.incarnation.0.as_slice())
        .execute(&mut *tx)
        .await?;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM adoption_bindings
            WHERE room=? AND address=? AND identity=? AND lifetime=?)",
        )
        .bind(room)
        .bind(&who.address)
        .bind(who.identity.as_slice())
        .bind(who.incarnation.0.as_slice())
        .fetch_one(&mut *tx)
        .await?
        {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }
}

#[cfg(test)]
impl Db {
    // Model the two sides of the coordinated version 1 upgrade using
    // existing foreign keys, without sharing either server's directory.
    pub(crate) async fn followed_at_upgrade(
        &self,
        room: &str,
        hub: &str,
        account: &Account,
    ) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query("INSERT INTO adoption_follows(room,hub) VALUES(?,?)")
            .bind(room)
            .bind(hub)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO adoption_lifetimes(lifetime) VALUES(?)")
            .bind(account.incarnation.0.as_slice())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn frozen_at_upgrade(&self, room: &str) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO room_generations(room,generation,revision,phase,cutover,epoch) VALUES(?,1,1,'awaiting',unixepoch(),1)").bind(room).execute(&self.pool).await?;
        Ok(())
    }
    pub(crate) async fn resolved_at_upgrade(
        &self,
        room: &str,
        host: &str,
        account: &Account,
    ) -> anyhow::Result<bool> {
        let mut conn = self.pool.acquire().await?;
        Ok(
            resolve(&mut conn, room, &account.address, account.identity, host)
                .await?
                .as_ref()
                == Some(account),
        )
    }
}
