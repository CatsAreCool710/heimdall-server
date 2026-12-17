//! Materialize the authority already verified by the channel's signature
//! chain. Never derive rights from a session, a capacity row or the quota
//! counter. Keep last good assignments through an unreadable update.

use super::Db;
use hermod_proto::{
    IdentityInfo, account_key, account_of_server,
    binding::{Account, Channel, Id},
    control::{Authority, rules_hash},
    moderation::{Admin, ChannelState, Level, first_link},
    record::Digest,
    split_address, user_key,
};
use sqlx::{Row, SqliteConnection};

async fn principal(
    conn: &mut SqliteConnection,
    address: &str,
    domain: &str,
) -> anyhow::Result<Option<Account>> {
    let Some(address) = account_of_server(address, domain) else {
        return Ok(None);
    };
    let Some(row) = sqlx::query(
        "SELECT a.incarnation,u.identity FROM account_lifetimes a JOIN users u ON u.id=a.account
        WHERE u.name_key=? AND u.pending=0 AND u.identity IS NOT NULL",
    )
    .bind(user_key(split_address(&address).0))
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    let Ok(info) = serde_json::from_str::<IdentityInfo>(row.try_get("identity")?) else {
        return Ok(None);
    };
    let Ok(identity) = info.identity_key.try_into() else {
        return Ok(None);
    };
    Ok(Some(Account {
        address,
        incarnation: Id(row.try_get::<&[u8], _>("incarnation")?.try_into()?),
        identity,
    }))
}

async fn register_local(
    conn: &mut SqliteConnection,
    owner: &Admin,
    channel: i64,
    authority: &Authority,
) -> anyhow::Result<()> {
    let address = account_key(&owner.address);
    let Some(token) = sqlx::query_scalar::<_, Vec<u8>>(
        "INSERT INTO channel_owners(channel,address,identity)
        VALUES(?,?,?) ON CONFLICT(channel,address) DO NOTHING RETURNING registration",
    )
    .bind(channel)
    .bind(&address)
    .bind(&owner.key)
    .fetch_optional(&mut *conn)
    .await?
    else {
        // A different key invalidates the previous holding. A disputed
        // assignment cannot silently rebind after directory changes.
        return Ok(());
    };
    let host = &authority.channel.host;
    let Some(a) = principal(conn, &address, host)
        .await?
        .filter(|a| a.identity.as_slice() == owner.key)
    else {
        // A remote home must provide its own registration. A failed
        // local match remains unknown even if a name is later reused.
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO home_assignments(registration,incarnation,identity,host,revision,phase)
        VALUES(?,?,?,?,?,'active')",
    )
    .bind(&token)
    .bind(a.incarnation.0.as_slice())
    .bind(&owner.key)
    .bind(host)
    .bind(i64::try_from(authority.revision)?)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE channel_owners SET incarnation=?,active=1 WHERE registration=?")
        .bind(a.incarnation.0.as_slice())
        .bind(token)
        .execute(conn)
        .await?;
    Ok(())
}

async fn unknown(conn: &mut SqliteConnection, id: i64) -> anyhow::Result<()> {
    sqlx::query("UPDATE authority_heads SET status='unknown' WHERE channel=?")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// A verified move changes the current room without changing the signed
/// origin. Missing or damaged data cannot release a registration.
pub(super) async fn index(
    conn: &mut SqliteConnection,
    room: &str,
    domain: &str,
) -> anyhow::Result<()> {
    let Some(row)=sqlx::query("SELECT c.id,c.state,h.creation,h.origin,h.host,h.roster,h.transition,x.revision
        FROM channels c JOIN authority_heads h ON h.channel=c.id JOIN channel_controls x ON x.channel=c.id
        WHERE c.room_id=?").bind(room).fetch_optional(&mut *conn).await? else {return Ok(())};
    let id = row.try_get::<i64, _>("id")?;
    if row
        .try_get::<Option<&str>, _>("host")?
        .is_some_and(|h| h != domain)
    {
        return unknown(conn, id).await;
    }
    let Some(json) = row.try_get::<Option<&str>, _>("state")? else {
        sqlx::query("UPDATE authority_heads SET status=CASE WHEN origin IS NULL THEN 'unsigned' ELSE 'unknown' END WHERE channel=?")
            .bind(id).execute(conn).await?;
        return Ok(());
    };
    let Ok(state) = serde_json::from_str::<ChannelState>(json) else {
        return unknown(conn, id).await;
    };
    let Some(admins) = state.admins(None) else {
        return unknown(conn, id).await;
    };
    let origin_hash = first_link(&admins.roster.origin);
    let prev = row.try_get::<Option<&[u8]>, _>("roster")?;
    if row
        .try_get::<Option<&[u8]>, _>("origin")?
        .is_some_and(|h| h != origin_hash)
        || prev.is_some_and(|h| !state.rosters.iter().any(|r| r.hash() == h))
        || (state.policy.is_some() && state.rules_for(room, None).is_none())
        || row.try_get::<Option<&[u8]>, _>("transition")?.is_some()
    {
        return unknown(conn, id).await;
    }
    let owners = admins
        .roster
        .admins
        .iter()
        .filter(|a| a.level == Level::Owner)
        .collect::<Vec<_>>();
    if owners.is_empty()
        || owners
            .iter()
            .any(|o| o.key.len() != 32 || split_address(&o.address).1.is_none())
    {
        return unknown(conn, id).await;
    }
    let authority = Authority {
        channel: Channel {
            host: domain.into(),
            creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
            origin_hash,
        },
        revision: u64::try_from(row.try_get::<i64, _>("revision")?)?,
        roster: Digest(admins.pin.hash.as_slice().try_into()?),
        policy: state.policy.as_ref().map(rules_hash),
        transition: None,
    };
    let old =
        sqlx::query("SELECT registration,address,identity FROM channel_owners WHERE channel=?")
            .bind(id)
            .fetch_all(&mut *conn)
            .await?;
    // Obtain incoming registrations before releasing any outgoing ones.
    for owner in &owners {
        if old.iter().any(|r| {
            r.get::<&str, _>("address") == account_key(&owner.address)
                && r.get::<&[u8], _>("identity") != owner.key
        }) {
            return unknown(conn, id).await;
        }
    }
    for owner in &owners {
        register_local(conn, owner, id, &authority).await?;
    }
    for current in old {
        let address = current.try_get::<&str, _>("address")?;
        if !owners.iter().any(|o| account_key(&o.address) == address) {
            sqlx::query("DELETE FROM channel_owners WHERE registration=?")
                .bind(current.try_get::<&[u8], _>("registration")?)
                .execute(&mut *conn)
                .await?;
        }
    }
    sqlx::query("UPDATE authority_heads SET host=?,origin=?,roster=?,policy=?,status='verified' WHERE channel=?")
        .bind(domain).bind(origin_hash.as_slice()).bind(authority.roster.0.as_slice())
        .bind(authority.policy.map(|d|d.0.to_vec())).bind(id).execute(conn).await?;
    Ok(())
}

impl Db {
    /// Run inside startup, before serving any account requests. The same
    /// write lock serializes reconciliation with creation and settlement.
    pub(crate) async fn reconcile_authority(&self, domain: &str) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        let pending: Vec<String> = sqlx::query_scalar(
            "SELECT c.room_id FROM channels c JOIN authority_heads h ON h.channel=c.id
            WHERE h.status='pending' OR h.host!=?",
        )
        .bind(domain)
        .fetch_all(&mut *tx)
        .await?;
        for room in pending {
            index(&mut tx, &room, domain).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Serialize a terminal account operation against new local and
    /// federated grants, including when invoked by an offline command.
    pub async fn begin_settlement(&self, id: i64, domain: &str) -> anyhow::Result<()> {
        self.reconcile_authority(domain).await?;
        let mut tx = self.begin_write().await?;
        Self::check_settled(&mut tx, id).await?;
        let done = sqlx::query("UPDATE account_lifetimes SET fenced=1 WHERE account=?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        anyhow::ensure!(done.rows_affected() == 1, "Account unavailable.");
        tx.commit().await?;
        Ok(())
    }

    /// An incomplete home index blocks account erasure. Return no facts
    /// about any affected channel to the operator.
    pub(super) async fn check_settled(conn: &mut SqliteConnection, id: i64) -> anyhow::Result<()> {
        let blocked:bool=sqlx::query_scalar("SELECT EXISTS(
            SELECT 1 FROM account_lifetimes a JOIN users u ON a.account=u.id WHERE a.account=? AND (
                EXISTS(SELECT 1 FROM home_assignments g WHERE g.incarnation=a.incarnation)
                OR (a.historical AND EXISTS(SELECT 1 FROM unreconciled_hosts))
                OR EXISTS(SELECT 1 FROM authority_heads WHERE status IN ('pending','unknown'))
                OR EXISTS(SELECT 1 FROM channel_owners o JOIN authority_heads h ON h.channel=o.channel
                    WHERE o.active=0 AND o.address=u.name_key || '@' || h.host)))")
            .bind(id).fetch_one(conn).await?;
        anyhow::ensure!(!blocked, "Account settlement is incomplete.");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_e2ee::AccountSecret;
    use hermod_proto::moderation::NextRoster;
    const HOST: &str = "example.org";

    async fn owner(db: &Db, name: &str) -> anyhow::Result<(i64, AccountSecret, Admin)> {
        let id = db.create_user(name, "a password").await?.id;
        let secret = AccountSecret::generate();
        db.set_identity(id, &secret.identity_info()).await?;
        let admin = Admin {
            address: format!("{name}@{HOST}"),
            key: secret.identity_key(),
            level: Level::Owner,
        };
        Ok((id, secret, admin))
    }

    async fn assignments(db: &Db) -> anyhow::Result<Vec<(String, Vec<u8>, String)>> {
        Ok(sqlx::query_as("SELECT address,registration,phase FROM channel_owners JOIN home_assignments USING(registration) ORDER BY address").fetch_all(&db.pool).await?)
    }

    async fn existing(db: &Db, room: &str, state: &ChannelState, maker: i64) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO channels(room_id,state,created_by) VALUES(?,?,?)")
            .bind(room)
            .bind(serde_json::to_string(state)?)
            .bind(maker)
            .execute(&db.pool)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn reconcile_current_signatures_preserve_only_continuous_ownership() -> anyhow::Result<()>
    {
        let db = Db::open_in_memory().await?;
        let (kim, key, k) = owner(&db, "Kim").await?;
        let (sam, second, s) = owner(&db, "Sam").await?;
        let (ana, _, a) = owner(&db, "Ana").await?;
        let mut state = ChannelState::start(
            "den",
            key.sign_roster(&NextRoster::first("den").roster(vec![k.clone()])),
        )
        .unwrap();
        let next = state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![s.clone(), a.clone()]);
        assert!(state.extend(key.sign_roster(&next)));
        existing(&db, "den", &state, kim).await?;
        db.note_member("den", kim).await?;
        db.reconcile_authority(HOST).await?;
        let before = assignments(&db).await?;
        assert_eq!(before.len(), 2);
        assert_eq!(before[0].0, "ana@example.org");
        assert_eq!(before[1].0, "sam@example.org");
        assert!(db.begin_settlement(sam, HOST).await.is_err());
        assert!(db.delete_user("Sam").await.is_err());
        db.begin_settlement(kim, HOST).await?;
        db.erase_settled(kim).await?;
        let next = state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![s.clone()]);
        assert!(state.extend(second.sign_roster(&next)));
        db.set_channel_state(HOST, "den", &state).await?;
        assert_eq!(assignments(&db).await?, before[1..]);
        db.begin_settlement(ana, HOST).await?;
        // A new grant cannot land behind the account's deletion fence.
        let next = state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![s, a]);
        assert!(state.extend(second.sign_roster(&next)));
        assert!(db.set_channel_state(HOST, "den", &state).await.is_err());
        assert_eq!(assignments(&db).await?, before[1..]);
        db.erase_settled(ana).await?;
        db.reconcile_authority(HOST).await?;
        assert_eq!(assignments(&db).await?, before[1..]);
        Ok(())
    }

    #[tokio::test]
    async fn reassignment_and_reuse_cannot_restore_an_old_holding() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let (kim, key, k) = owner(&db, "Kim").await?;
        let mut state = ChannelState::start(
            "den",
            key.sign_roster(&NextRoster::first("den").roster(vec![k])),
        )
        .unwrap();
        existing(&db, "den", &state, kim).await?;
        db.reconcile_authority(HOST).await?;
        let token = |room: &'static str| {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT creation FROM authority_heads JOIN channels ON channel=id WHERE room_id=?",
            )
            .bind(room)
            .fetch_one(&db.pool)
        };
        let original = token("den").await?;
        sqlx::query("UPDATE channels SET room_id='second' WHERE room_id='den'")
            .execute(&db.pool)
            .await?;
        db.reconcile_authority(HOST).await?;
        assert_eq!(token("second").await?, original);
        db.set_identity(kim, &AccountSecret::generate().identity_info())
            .await?;
        assert_eq!(assignments(&db).await?[0].2, "disputed");
        db.set_identity(kim, &key.identity_info()).await?;
        assert_eq!(assignments(&db).await?[0].2, "disputed");
        state.rosters[0].signature[0] ^= 1;
        db.set_channel_state(HOST, "second", &state).await?;
        assert_eq!(assignments(&db).await?.len(), 1);
        assert!(db.begin_settlement(kim, HOST).await.is_err());
        sqlx::query("DELETE FROM channels")
            .execute(&db.pool)
            .await?;
        assert!(assignments(&db).await?.is_empty());
        db.begin_settlement(kim, HOST).await?;
        let old = principal(&mut *db.pool.acquire().await?, "kim@example.org", HOST)
            .await?
            .unwrap();
        db.erase_settled(kim).await?;
        let new = db.create_user("Kim", "another password").await?.id;
        db.set_identity(new, &key.identity_info()).await?;
        let fresh = principal(&mut *db.pool.acquire().await?, "kim@example.org", HOST)
            .await?
            .unwrap();
        assert_ne!(old.incarnation, fresh.incarnation);
        assert_eq!(old.identity, fresh.identity);
        existing(&db, "den", &state, new).await?;
        db.reconcile_authority(HOST).await?;
        assert_ne!(token("den").await?, original);
        assert!(assignments(&db).await?.is_empty());
        assert!(db.begin_settlement(new, HOST).await.is_err());
        Ok(())
    }
}
