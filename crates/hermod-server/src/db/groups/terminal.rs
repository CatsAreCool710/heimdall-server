//! Resolve an account's last signed standing against the actual
//! occupants, including rooms without a channel membership row.
use super::{live::Live, *};
use hermod_proto::{
    binding::Account,
    control::{AccountStanding, Standing},
    proposed::{Cause, Evidence},
};

pub(super) async fn recorded(
    conn: &mut SqliteConnection,
    who: &Account,
    host: Option<&str>,
) -> anyhow::Result<Option<(Evidence, AccountStanding)>> {
    let Some(domain) = hermod_proto::split_address(&who.address).1 else {
        return Ok(None);
    };
    let Some(row) = sqlx::query(
        "SELECT signed,signer,0 AS retired,NULL AS generation FROM closed_lifetimes WHERE lifetime=?1 AND address=?2 AND identity=?3
        UNION ALL SELECT s.signed,s.signer,1,NULL FROM identity_retirements r JOIN signed_standing s USING(event)
        WHERE r.lifetime=?1 AND r.address=?2 AND r.identity=?3
        UNION ALL SELECT signed,NULL,NOT closed,generation FROM remote_endings
        WHERE lifetime=?1 AND address=?2 AND identity=?3 AND home=?4",
    )
    .bind(who.incarnation.0.as_slice())
    .bind(&who.address)
    .bind(who.identity.as_slice())
    .bind(domain)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let event: Signed<AccountStanding> = serde_json::from_slice(row.try_get("signed")?)?;
    let generation: Option<i64> = row.try_get("generation")?;
    ensure!(
        host.is_none_or(|h| (h != domain) == generation.is_some()),
        "Wrong terminal authority"
    );
    let key = match generation {
        Some(generation) => super::super::delivery::history(conn, domain, generation).await?,
        None => super::signing_key(conn, row.try_get("signer")?)
            .await?
            .context("Unverified closing key")?,
    };
    let last = event.open(&key.key).context("Invalid account signature")?;
    let retired: bool = row.try_get("retired")?;
    ensure!(
        last.account == *who
            && who.at_home(domain)
            && key
                .origin(domain)
                .issued(&last.issuer, crate::history::now())
            && (if retired {
                last.retirement().is_some()
            } else {
                last.standing == Standing::Closed
            })
            && last.sequence != 0,
        "Invalid final standing"
    );
    Ok(Some((
        Evidence {
            id: last.event,
            source: if retired {
                Cause::Retired { event }
            } else {
                Cause::Closed { event }
            },
        },
        last,
    )))
}

pub(super) async fn retired(
    conn: &mut SqliteConnection,
    account: &Account,
) -> anyhow::Result<Option<hermod_proto::identity::Change>> {
    Ok(recorded(conn, account, None)
        .await?
        .and_then(|(_, status)| status.retirement()))
}

pub(super) async fn verified(
    conn: &mut SqliteConnection,
    live: &Live,
    place: &Admission,
    e: &Evidence,
) -> anyhow::Result<bool> {
    Ok(recorded(conn, &place.account, Some(&live.key.domain))
        .await?
        .is_some_and(|(bound, _)| &bound == e))
}

pub(super) async fn apply(
    conn: &mut SqliteConnection,
    place: &Admission,
    domain: &str,
) -> anyhow::Result<bool> {
    let Some((e, _)) = recorded(conn, &place.account, Some(domain)).await? else {
        return Ok(false);
    };
    let source = serde_json::to_vec(place)?;
    let digest = Digest::of("final closure occupied admission", &[&source]);
    sqlx::query("INSERT INTO removal_causes(room,digest,cause,source) VALUES(?,?,?,?)")
        .bind(&place.group.room)
        .bind(digest.0.as_slice())
        .bind(serde_json::to_vec(&e)?)
        .bind(source)
        .execute(conn)
        .await?;
    Ok(true)
}

/// Resolve only the incarnation present at upgrade. Re-registering even
/// the same name and public key does not revive an old credential.
pub(in crate::db) async fn at_cutover(
    conn: &mut SqliteConnection,
    address: &str,
    identity: [u8; 32],
    domain: &str,
) -> anyhow::Result<Option<Account>> {
    let Some(address) = hermod_proto::account_of_server(address, domain) else {
        return Ok(None);
    };
    if let Some(id) = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT lifetime FROM closed_lifetimes
            WHERE address=?1 AND identity=?2 AND historical
            UNION ALL SELECT lifetime FROM identity_retirements
            WHERE address=?1 AND identity=?2 AND historical",
    )
    .bind(&address)
    .bind(identity.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    {
        let who = Account {
            address,
            identity,
            incarnation: Id(id.as_slice().try_into()?),
        };
        return Ok(recorded(conn, &who, Some(domain)).await?.map(|_| who));
    }
    let Some(principal) = authority::principal(conn, &address, domain)
        .await?
        .filter(|a| a.identity == identity)
    else {
        return Ok(None);
    };
    let historical=sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM account_lifetimes a JOIN adoption_lifetimes d ON d.lifetime=a.incarnation WHERE a.incarnation=? AND NOT a.fenced)")
        .bind(principal.incarnation.0.as_slice()).fetch_one(conn).await?;
    Ok(historical.then_some(principal))
}

pub(in crate::db) async fn close(
    conn: &mut SqliteConnection,
    id: i64,
    domain: &str,
    key_id: &str,
    signer: &ed25519_dalek::SigningKey,
    permits: &permits::Permits,
) -> anyhow::Result<Vec<String>> {
    let row=sqlx::query("SELECT u.name_key,u.identity,u.local_only AS local,u.device_list,a.incarnation,
        EXISTS(SELECT 1 FROM adoption_lifetimes d WHERE d.lifetime=a.incarnation) AS historical
        FROM users u JOIN account_lifetimes a ON a.account=u.id WHERE u.id=? AND a.fenced AND NOT u.pending")
        .bind(id).fetch_one(&mut *conn).await?;
    let lifetime: &[u8] = row.try_get("incarnation")?;
    if row.try_get::<Option<&str>, _>("identity")?.is_none() {
        ensure!(
            !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM group_admissions WHERE lifetime=?1)
             OR EXISTS(SELECT 1 FROM contact_rooms WHERE inviter=?1 OR recipient=?1)"
            )
            .bind(lifetime)
            .fetch_one(&mut *conn)
            .await?,
            "Account has devices without a verified identity"
        );
        return Ok(Vec::new());
    }
    let address = format!("{}@{domain}", row.try_get::<&str, _>("name_key")?);
    let who = authority::principal(conn, &address, domain)
        .await?
        .context("Missing closing identity")?;
    ensure!(who.incarnation.0 == lifetime, "Closing authority changed");
    let now = crate::history::now();
    let issuer = super::super::standing::Issuer {
        domain,
        id: key_id,
        signer,
        now,
    };
    let event = issuer
        .sign(conn, &who, Id::fresh(), Standing::Closed)
        .await?;
    let final_list = row
        .try_get::<Option<&str>, _>("device_list")?
        .map(serde_json::from_str::<hermod_proto::keys::SignedDeviceList>)
        .transpose()?
        .map(|list| {
            Digest::of("closed account directory", &[&list.list])
                .0
                .to_vec()
        });
    sqlx::query("INSERT INTO closed_lifetimes(lifetime,address,identity,historical,local,final_list,signed,signer,issued)
        VALUES(?,?,?,?,?,?,?,?,?)").bind(lifetime).bind(address).bind(who.identity.as_slice())
        .bind(row.try_get::<bool,_>("historical")?).bind(row.try_get::<bool,_>("local")?)
        .bind(final_list)
        .bind(serde_json::to_vec(&event)?).bind(key_id).bind(now).execute(&mut *conn).await?;
    end_identity(conn, &who, &event, &issuer, permits).await
}

pub(in crate::db) async fn end_identity(
    conn: &mut SqliteConnection,
    who: &Account,
    event: &Signed<AccountStanding>,
    issuer: &super::super::standing::Issuer<'_>,
    permits: &permits::Permits,
) -> anyhow::Result<Vec<String>> {
    let domain = issuer.domain;
    let lifetime = who.incarnation.0.as_slice();
    let ended = contacts::close(conn, who, event, issuer, permits).await?;
    let rooms = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT room FROM group_admissions WHERE lifetime=? ORDER BY room",
    )
    .bind(lifetime)
    .fetch_all(&mut *conn)
    .await?;
    for room in rooms {
        let mut live = Live::load(conn, &room)
            .await?
            .context("Missing occupied group")?;
        ensure!(live.key.domain == domain, "Foreign group");
        let mut found = false;
        let mut changed = false;
        for place in live
            .places
            .iter()
            .filter(|p| p.account.incarnation == who.incarnation)
        {
            found = true;
            if &place.account == who {
                ensure!(apply(conn, place, domain).await?, "Missing terminal proof");
                changed = true;
            } else {
                ensure!(
                    retired(conn, &place.account).await?.is_some(),
                    "Unable to verify closing identity"
                );
            }
        }
        ensure!(found, "Missing closing admission");
        if changed {
            permits.pause(&room);
            live.bump(conn).await?;
        }
    }
    Ok(ended)
}
