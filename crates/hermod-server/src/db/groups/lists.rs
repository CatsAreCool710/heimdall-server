//! Directory writes are the source of truth even when none of the
//! account's devices are connected. Preserve signed bytes, exact occupied
//! places and cancellation proofs in the directory writer's transaction.
use super::{live::Live, removals::Queue, *};
use hermod_proto::{
    keys::SignedDeviceList,
    proposed::{Cancellation, Cause, Evidence, Superseding},
};

pub(super) async fn current(
    conn: &mut SqliteConnection,
    p: &Admission,
) -> anyhow::Result<Option<SignedDeviceList>> {
    for_account(conn, &p.account).await
}

pub(super) async fn for_account(
    conn: &mut SqliteConnection,
    account: &hermod_proto::binding::Account,
) -> anyhow::Result<Option<SignedDeviceList>> {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT u.device_list FROM users u JOIN account_lifetimes l ON l.account=u.id
        WHERE l.incarnation=? AND u.device_list IS NOT NULL",
    )
    .bind(account.incarnation.0.as_slice())
    .fetch_optional(conn)
    .await?;
    Ok(json.map(|s| serde_json::from_str(&s)).transpose()?)
}

pub(in crate::db) async fn changed(
    conn: &mut SqliteConnection,
    user: i64,
    version: i64,
    list: &SignedDeviceList,
    permits: &permits::Permits,
) -> anyhow::Result<()> {
    let rows = sqlx::query(
        "SELECT g.room,g.admission FROM group_admissions g JOIN account_lifetimes a
        ON a.incarnation=g.lifetime WHERE a.account=? ORDER BY g.room,g.leaf",
    )
    .bind(user)
    .fetch_all(&mut *conn)
    .await?;
    let mut changed = std::collections::BTreeSet::new();
    for row in rows {
        let place: Admission = serde_json::from_slice(row.try_get("admission")?)?;
        let room = row.try_get::<&str, _>("room")?;
        if terminal::retired(conn, &place.account).await?.is_some() {
            continue;
        }
        let directory = list
            .open(&place.account.identity)
            .context("Unverified account list")?;
        ensure!(
            directory.address == place.account.address
                && version == i64::try_from(directory.version)?
                && room == place.group.room,
            "Inconsistent account list"
        );
        if apply(conn, &place, list).await? {
            changed.insert(room.to_owned());
        }
    }
    for room in changed {
        permits.pause(&room);
        let mut live = Live::load(conn, &room)
            .await?
            .context("Unverified room membership")?;
        live.bump(conn).await?;
    }
    Ok(())
}

// The same cause can outlive a newer device list. A re-list must
// withdraw just this cause, even if another cause retains the leaf.
pub(super) async fn apply(
    conn: &mut SqliteConnection,
    place: &Admission,
    list: &SignedDeviceList,
) -> anyhow::Result<bool> {
    let room = &place.group.room;
    let source = serde_json::to_vec(place)?;
    let digest = Digest::of("device directory admission", &[&source]);
    let old = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT cause FROM removal_causes WHERE room=? AND digest=?",
    )
    .bind(room)
    .bind(digest.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?
    .map(|b| serde_json::from_slice::<Evidence>(&b))
    .transpose()?;
    let cause = Cause::Delisted {
        account: place.account.clone(),
        list: list.clone(),
    };
    if cause.covers_delisting(place, list) {
        let id = old.map_or_else(Id::fresh, |e| e.id);
        let evidence = Evidence { id, source: cause };
        sqlx::query(
            "INSERT INTO removal_causes(room,digest,cause,source) VALUES(?,?,?,?)
            ON CONFLICT(room,digest) DO UPDATE SET cause=excluded.cause",
        )
        .bind(room)
        .bind(digest.0.as_slice())
        .bind(serde_json::to_vec(&evidence)?)
        .bind(source)
        .execute(conn)
        .await?;
        return Ok(true);
    }
    ensure!(
        list.open(&place.account.identity).is_some_and(
            |d| d.address == place.account.address && d.has(&place.device, &place.device_key)
        ),
        "Unverified device reinstatement"
    );
    let Some(old) = old else { return Ok(false) };
    withdraw(
        conn,
        place,
        digest,
        old.id,
        Superseding::Devices { list: list.clone() },
    )
    .await?;
    Ok(true)
}

pub(super) async fn withdraw(
    conn: &mut SqliteConnection,
    place: &Admission,
    digest: Digest,
    id: Id,
    superseding: Superseding,
) -> anyhow::Result<()> {
    let room = &place.group.room;
    if let Some(data) =
        sqlx::query_scalar::<_, Vec<u8>>("SELECT backing FROM group_batches WHERE room=?")
            .bind(room)
            .fetch_optional(&mut *conn)
            .await?
    {
        let mut queue: Queue = serde_json::from_slice(&data)?;
        if let Some(p) = queue.items.iter().find(|p| {
            p.target.place == *place && (p.target.cause == id || p.target.overlaps.contains(&id))
        }) {
            queue.canceled.push(Cancellation {
                reference: p.target.reference,
                cause: id,
                superseding,
            });
            sqlx::query("UPDATE group_batches SET backing=? WHERE room=?")
                .bind(serde_json::to_vec(&queue)?)
                .bind(room)
                .execute(&mut *conn)
                .await?;
        }
    }
    sqlx::query("DELETE FROM removal_causes WHERE room=? AND digest=?")
        .bind(room)
        .bind(digest.0.as_slice())
        .execute(conn)
        .await?;
    Ok(())
}
impl Db {
    pub(crate) async fn observes(&self, room: &str) -> anyhow::Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM public_heads WHERE room=?)")
                .bind(room)
                .fetch_one(&self.pool)
                .await?,
        )
    }
}
