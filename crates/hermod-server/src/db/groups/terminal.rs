//! Resolve an account's last signed standing against the actual
//! occupants, including rooms without a channel membership row.
use super::{live::Live, *};
use hermod_proto::{
    binding::Account,
    control::{AccountStanding, Issuance, Standing},
    proposed::{Cause, Evidence},
};

async fn recorded(
    conn: &mut SqliteConnection,
    who: &Account,
    domain: &str,
) -> anyhow::Result<Option<Evidence>> {
    let Some(row) = sqlx::query(
        "SELECT signed,signer FROM closed_lifetimes WHERE lifetime=? AND address=? AND identity=?",
    )
    .bind(who.incarnation.0.as_slice())
    .bind(&who.address)
    .bind(who.identity.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let event: Signed<AccountStanding> = serde_json::from_slice(row.try_get("signed")?)?;
    let key = super::signing_key(conn, row.try_get("signer")?)
        .await?
        .context("Unverified closing key")?;
    let last = event.open(&key.key).context("Invalid account signature")?;
    ensure!(
        last.account == *who
            && who.at_home(domain)
            && key
                .origin(domain)
                .issued(&last.issuer, crate::history::now())
            && last.standing == Standing::Closed
            && last.sequence != 0,
        "Invalid final standing"
    );
    Ok(Some(Evidence {
        id: last.event,
        source: Cause::Closed { event },
    }))
}

pub(super) async fn verified(
    conn: &mut SqliteConnection,
    live: &Live,
    place: &Admission,
    e: &Evidence,
) -> anyhow::Result<bool> {
    Ok(recorded(conn, &place.account, &live.key.domain)
        .await?
        .as_ref()
        == Some(e))
}

pub(super) async fn apply(
    conn: &mut SqliteConnection,
    place: &Admission,
    domain: &str,
) -> anyhow::Result<bool> {
    let Some(e) = recorded(conn, &place.account, domain).await? else {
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
            WHERE address=? AND identity=? AND historical",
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
        return Ok(recorded(conn, &who, domain).await?.map(|_| who));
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
) -> anyhow::Result<()> {
    let row=sqlx::query("SELECT u.name_key,u.identity,u.local_only AS local,u.device_list,a.incarnation,a.standing_sequence,
        EXISTS(SELECT 1 FROM adoption_lifetimes d WHERE d.lifetime=a.incarnation) AS historical
        FROM users u JOIN account_lifetimes a ON a.account=u.id WHERE u.id=? AND a.fenced AND NOT u.pending")
        .bind(id).fetch_one(&mut *conn).await?;
    let lifetime: &[u8] = row.try_get("incarnation")?;
    let rooms = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT room FROM group_admissions WHERE lifetime=? ORDER BY room",
    )
    .bind(lifetime)
    .fetch_all(&mut *conn)
    .await?;
    if row.try_get::<Option<&str>, _>("identity")?.is_none() {
        ensure!(
            rooms.is_empty(),
            "Account has devices without a verified identity"
        );
        return Ok(());
    }
    let address = format!("{}@{domain}", row.try_get::<&str, _>("name_key")?);
    let who = authority::principal(conn, &address, domain)
        .await?
        .context("Missing closing identity")?;
    let key = super::signing_key(conn, key_id)
        .await?
        .context("Missing closing key")?;
    let now = crate::history::now();
    ensure!(
        who.incarnation.0 == lifetime
            && key.valid_at(now)
            && key.key.as_slice() == signer.verifying_key().as_bytes(),
        "Closing authority changed"
    );
    let next = row
        .try_get::<i64, _>("standing_sequence")?
        .checked_add(1)
        .context("Standing sequence exhausted")?;
    let event = Signed::sign(
        &AccountStanding {
            issuer: Issuance {
                domain: domain.into(),
                generation: key.generation,
                key: key_id.into(),
                at: now,
            },
            account: who.clone(),
            sequence: u64::try_from(next)?,
            event: Id::fresh(),
            standing: Standing::Closed,
        },
        signer,
    )
    .context("Unable to sign closure")?;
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
    for room in rooms {
        let mut live = Live::load(conn, &room)
            .await?
            .context("Missing occupied group")?;
        ensure!(live.key.domain == domain, "Foreign group");
        let mut found = false;
        for place in live
            .places
            .iter()
            .filter(|p| p.account.incarnation == who.incarnation)
        {
            ensure!(
                place.account == who && apply(conn, place, domain).await?,
                "Unable to verify closing identity"
            );
            found = true;
        }
        ensure!(found, "Missing closing admission");
        permits.pause(&room);
        live.bump(conn).await?;
    }
    Ok(())
}
