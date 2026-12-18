//! A recipient's home records a destination before forwarding consent.
//! Closing or replacing the identity records the signed delivery before
//! removing that route, in the same writer that settles the account.
use super::{Db, authority::principal, standing::Issuer};
use anyhow::{Context, ensure};
use hermod_proto::{
    binding::{Account, Id},
    control::{AccountStanding, Standing, settlement::Delivery},
    record::Signed,
    wire::Forwarded,
};
use sqlx::SqliteConnection;

/// An open connection can predate closure and reuse of a name.
async fn live(
    conn: &mut SqliteConnection,
    user: i64,
    address: &str,
    home: &str,
) -> anyhow::Result<Option<Account>> {
    let Some(who) = principal(conn, address, home).await? else {
        return Ok(None);
    };
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users u JOIN account_lifetimes a ON a.account=u.id
         WHERE u.id=? AND a.incarnation=? AND NOT a.fenced AND NOT u.disabled
         AND u.suspended_until<=unixepoch() AND NOT u.local_only)",
    )
    .bind(user)
    .bind(who.incarnation.0.as_slice())
    .fetch_one(conn)
    .await?;
    Ok(allowed.then_some(who))
}

impl Db {
    pub(crate) async fn federating_principal(
        &self,
        user: i64,
        address: &str,
        home: &str,
    ) -> anyhow::Result<Option<Account>> {
        let mut tx = self.pool.begin().await?;
        live(&mut tx, user, address, home).await
    }

    pub(crate) async fn remember_host(
        &self,
        user: i64,
        home: &str,
        who: &Account,
        host: &str,
    ) -> anyhow::Result<bool> {
        if host == home || hermod_proto::federation::federation_domain(host).as_deref() != Ok(host)
        {
            return Ok(false);
        }
        let mut tx = self.begin_write().await?;
        if live(&mut tx, user, &who.address, home).await?.as_ref() != Some(who) {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO account_routes(lifetime,identity,destination) VALUES(?,?,?)
            ON CONFLICT(lifetime,identity,destination) DO NOTHING",
        )
        .bind(who.incarnation.0.as_slice())
        .bind(who.identity.as_slice())
        .bind(host)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}

pub(super) async fn forward(
    conn: &mut SqliteConnection,
    issuer: &Issuer<'_>,
    value: &AccountStanding,
    signed: &Signed<AccountStanding>,
) -> anyhow::Result<()> {
    let event = signed.clone();
    let change = match &value.standing {
        Standing::Closed => Forwarded::Closure { event },
        Standing::Retired { .. } => Forwarded::Standing { event },
        // A reversible restriction cannot end a contact or change
        // ownership on a different server.
        _ => return Ok(()),
    };
    let who = &value.account;
    let lifetime = who.incarnation.0.as_slice();
    let identity = who.identity.as_slice();
    let hosts = sqlx::query_scalar::<_, String>(
        "DELETE FROM account_routes
        WHERE lifetime=? AND identity=? RETURNING destination",
    )
    .bind(lifetime)
    .bind(identity)
    .fetch_all(&mut *conn)
    .await?;
    if hosts.is_empty() {
        return Ok(());
    }
    for host in hosts {
        enqueue(conn, issuer, &host, &change).await?;
    }
    Ok(())
}

/// Sign the newest list under the directory writer. An older list
/// cannot clear its replacement if its receipt arrives during this write.
pub(super) async fn devices(
    conn: &mut SqliteConnection,
    user: i64,
    version: i64,
    list: &hermod_proto::SignedDeviceList,
) -> anyhow::Result<()> {
    let routes = sqlx::query_as::<_, (Vec<u8>, Vec<u8>, String)>(
        "SELECT r.lifetime,r.identity,r.destination FROM account_routes r
         JOIN account_lifetimes a ON a.incarnation=r.lifetime JOIN users u ON u.id=a.account
         WHERE a.account=? AND NOT u.local_only AND NOT a.fenced",
    )
    .bind(user)
    .fetch_all(&mut *conn)
    .await?;
    if routes.is_empty() {
        return Ok(());
    }
    let now = crate::history::now();
    let keys = Db::stored_keys(conn).await?;
    let key = crate::federation::signing_key(&keys, now).context("No active delivery key")?;
    let signer = ed25519_dalek::SigningKey::from_bytes(key.secret.as_slice().try_into()?);
    for (lifetime, identity, host) in routes {
        let verified = list.open(&identity).context("Unverified routed list")?;
        let home = hermod_proto::split_address(&verified.address)
            .1
            .context("Missing list home")?;
        let who = principal(conn, &verified.address, home)
            .await?
            .context("Missing route account")?;
        ensure!(
            who.incarnation.0.as_slice() == lifetime
                && who.identity.as_slice() == identity
                && i64::try_from(verified.version)? == version
                && home != host,
            "Invalid route"
        );
        let issuer = Issuer {
            domain: home,
            id: &key.id,
            signer: &signer,
            now,
        };
        enqueue(
            conn,
            &issuer,
            &host,
            &Forwarded::Devices {
                account: who,
                list: list.clone(),
            },
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn enqueue(
    conn: &mut SqliteConnection,
    issuer: &Issuer<'_>,
    host: &str,
    change: &Forwarded,
) -> anyhow::Result<i64> {
    let key = super::groups::signing_key(conn, issuer.id)
        .await?
        .context("Unknown delivery key")?;
    ensure!(
        key.valid_at(issuer.now) && key.key.as_slice() == issuer.signer.verifying_key().as_bytes(),
        "Invalid delivery key"
    );
    let body = serde_json::to_vec(change)?;
    ensure!(
        body.len() <= hermod_proto::MAX_FRAME,
        "Oversize account delivery"
    );
    let id = Id::fresh();
    let delivery = Delivery {
        issuer: hermod_proto::control::Issuance {
            domain: issuer.domain.into(),
            generation: key.generation,
            key: key.id,
            at: issuer.now,
        },
        destination: host.into(),
        id,
        purpose: change.purpose(),
        body: Delivery::body(&body),
    };
    let header = Signed::sign(&delivery, issuer.signer).context("Cannot sign account delivery")?;
    let list = if let Forwarded::Devices { account, .. } = change {
        sqlx::query("DELETE FROM control_outbox WHERE destination=? AND list_lifetime=? AND list_identity=?")
            .bind(host).bind(account.incarnation.0.as_slice()).bind(account.identity.as_slice())
            .execute(&mut *conn).await?;
        Some(account)
    } else {
        None
    };
    let done=sqlx::query("INSERT INTO control_outbox(destination,delivery,request,header,body,list_lifetime,list_identity)
        SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE (SELECT count(*) FROM control_outbox WHERE destination=?1)<1000")
        .bind(host).bind(id.0.as_slice()).bind(header.digest().0.as_slice())
        .bind(serde_json::to_vec(&header)?).bind(body)
        .bind(list.map(|a|a.incarnation.0.as_slice())).bind(list.map(|a|a.identity.as_slice()))
        .execute(conn).await?;
    ensure!(done.rows_affected() == 1, "Delivery queue full");
    Ok(done.last_insert_rowid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, db::RestrictionBy, history::now};
    const HOME: &str = "example.org";
    const HOST: &str = "hermod.test";

    #[tokio::test]
    async fn a_contact_route_survives_until_the_terminal_delivery_is_durable() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("home.db");
        let db = Db::open(&path).await?;
        let user = db.create_user("Kim", "test password").await?.id;
        let identity = hermod_e2ee::AccountSecret::generate().identity_info();
        db.set_identity(user, &identity).await?;
        let who = db.local_principal("kim@example.org", HOME).await?.unwrap();
        let config = Config {
            domain: HOME.into(),
            ..Default::default()
        };
        assert!(!db.remember_host(user + 1, HOME, &who, HOST).await?);
        assert!(!db.remember_host(user, HOME, &who, HOME).await?);
        for _ in 0..2 {
            assert!(db.remember_host(user, HOME, &who, HOST).await?)
        }
        db.set_disabled(RestrictionBy::fixture(), "Kim", true)
            .await?;
        assert!(!db.remember_host(user, HOME, &who, HOST).await?);
        db.set_disabled(RestrictionBy::fixture(), "Kim", false)
            .await?;
        db.begin_settlement(user, HOME).await?;
        assert!(!db.remember_host(user, HOME, &who, HOST).await?);
        sqlx::query(
            "CREATE TRIGGER refuse_send BEFORE INSERT ON control_outbox
            BEGIN SELECT RAISE(ABORT,'interrupted delivery'); END",
        )
        .execute(&db.pool)
        .await?;
        let error = db.erase_settled(user, &config).await.unwrap_err();
        assert!(format!("{error:#}").contains("interrupted delivery"));
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM account_routes")
                .fetch_one(&db.pool)
                .await?,
            1
        );
        sqlx::query("DROP TRIGGER refuse_send")
            .execute(&db.pool)
            .await?;
        db.erase_settled(user, &config).await?;
        db.close().await;
        let db = Db::open(&path).await?;
        let rows = sqlx::query_as::<_, (String, Vec<u8>, Vec<u8>, Vec<u8>)>(
            "SELECT destination,request,header,body FROM control_outbox",
        )
        .fetch_all(&db.pool)
        .await?;
        assert_eq!(rows.len(), 1);
        let (to, hash, header, body) = &rows[0];
        let header: Signed<Delivery> = serde_json::from_slice(header)?;
        assert_eq!(hash, &header.digest().0);
        assert_eq!(to, HOST);
        let keys = crate::federation::keys::published(&db, now()).await?;
        let origin = keys[0].origin(HOME);
        let (_, Forwarded::Closure { event }) =
            Forwarded::received(&header, &origin, HOST, body, now()).unwrap()
        else {
            panic!("missing closure")
        };
        let closed = event.open(&origin.key.key).unwrap();
        assert_eq!(closed.account, who);
        assert_eq!(closed.standing, Standing::Closed);
        assert!(Forwarded::received(&header, &origin, "other.example", body, now()).is_none());
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM account_routes")
                .fetch_one(&db.pool)
                .await?,
            0
        );
        let new = db.create_user("Kim", "new password").await?.id;
        db.set_identity(new, &identity).await?;
        assert!(!db.remember_host(new, HOME, &who, HOST).await?);
        Ok(())
    }
}
