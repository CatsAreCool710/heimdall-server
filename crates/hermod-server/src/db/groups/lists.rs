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

pub(in crate::db) async fn for_account(
    conn: &mut SqliteConnection,
    account: &hermod_proto::binding::Account,
) -> anyhow::Result<Option<SignedDeviceList>> {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT u.device_list FROM users u JOIN account_lifetimes l ON l.account=u.id
        WHERE l.incarnation=? AND u.device_list IS NOT NULL",
    )
    .bind(account.incarnation.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(json) = json {
        return Ok(Some(serde_json::from_str(&json)?));
    }
    let data = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT signed FROM remote_device_lists WHERE lifetime=? AND address=? AND identity=?",
    )
    .bind(account.incarnation.0.as_slice())
    .bind(&account.address)
    .bind(account.identity.as_slice())
    .fetch_optional(conn)
    .await?;
    Ok(data.map(|s| serde_json::from_slice(&s)).transpose()?)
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
    reflect(conn, rows, version, list, permits).await
}

/// Bind the home-supplied lifetime to the independently verified
/// directory. This is the same writer that blocks sending and queues
/// every affected leaf, even in a room with no connected devices.
pub(in crate::db) async fn remote(
    conn: &mut SqliteConnection,
    home: &str,
    who: &hermod_proto::binding::Account,
    list: &SignedDeviceList,
    permits: &permits::Permits,
) -> anyhow::Result<bool> {
    if !who.at_home(home) || list.list.len() > hermod_proto::keys::MAX_DEVICE_LIST {
        return Ok(false);
    }
    let Some(verified) = list
        .open(&who.identity)
        .filter(|l| l.address == who.address && l.version > 0)
    else {
        return Ok(false);
    };
    let Ok(version) = i64::try_from(verified.version) else {
        return Ok(false);
    };
    // A route may already exist while the first query is in flight.
    // A receipt never grants admission, but a later writer cannot go
    // behind an acknowledged closure, key retirement or signed list.
    let identity = super::super::delivery::lookup_binding(who, false);
    let lifetime = super::super::delivery::lookup_binding(who, true);
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM control_receipts
        WHERE direction='received' AND peer=?1 AND binding IN (?2,?3)
        AND (list_version IS NULL OR list_version>?4 OR (list_version=?4 AND list_digest<>?5)))",
    )
    .bind(home)
    .bind(identity.0.as_slice())
    .bind(lifetime.0.as_slice())
    .bind(version)
    .bind(hermod_proto::keylog::device_list_hash(list).as_slice())
    .fetch_one(&mut *conn)
    .await?
    {
        return Ok(false);
    }
    // An independent login query cannot undo the higher signed version
    // another device has already learned through ordinary discovery.
    if let Some(row) = sqlx::query(
        "SELECT list_version,entry FROM federation_directory
        WHERE address=? AND identity_key=? AND list_version>=?",
    )
    .bind(&who.address)
    .bind(who.identity.as_slice())
    .bind(version)
    .fetch_optional(&mut *conn)
    .await?
    {
        if row.try_get::<i64, _>("list_version")? > version {
            return Ok(false);
        }
        if let Some(json) = row.try_get::<Option<&str>, _>("entry")? {
            let old: hermod_proto::federation::RemoteAccount = serde_json::from_str(json)?;
            if old.device_list.as_ref() != Some(list) {
                return Ok(false);
            }
        }
    }
    let lifetime = who.incarnation.0.as_slice();
    // A hostile home must never alias a local account or occupy a
    // different account's lifetime, even with a valid device list.
    if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM account_lifetimes WHERE incarnation=?1)
        OR EXISTS(SELECT 1 FROM closed_lifetimes WHERE lifetime=?1)
        OR EXISTS(SELECT 1 FROM remote_endings WHERE lifetime=?1 AND
            (address<>?2 OR identity=?3 OR closed))
        OR EXISTS(SELECT 1 FROM remote_device_lists WHERE address=?2 AND lifetime<>?1)",
    )
    .bind(lifetime)
    .bind(&who.address)
    .bind(who.identity.as_slice())
    .fetch_one(&mut *conn)
    .await?
    {
        return Ok(false);
    }
    if let Some(old) = sqlx::query(
        "SELECT address,identity,version,signed FROM remote_device_lists WHERE lifetime=?",
    )
    .bind(lifetime)
    .fetch_optional(&mut *conn)
    .await?
    {
        let before: i64 = old.try_get("version")?;
        if old.try_get::<&str, _>("address")? != who.address
            || old.try_get::<&[u8], _>("identity")? != who.identity
            || before > version
        {
            return Ok(false);
        }
        if before == version {
            let prior: SignedDeviceList = serde_json::from_slice(old.try_get("signed")?)?;
            if &prior != list {
                return Ok(false);
            }
            sqlx::query("UPDATE remote_device_lists SET checked_at=unixepoch() WHERE lifetime=?")
                .bind(lifetime)
                .execute(conn)
                .await?;
            return Ok(true);
        }
    }
    sqlx::query(
        "INSERT INTO remote_device_lists(lifetime,address,identity,version,signed,checked_at)
        VALUES(?,?,?,?,?,unixepoch()) ON CONFLICT(lifetime) DO UPDATE SET version=excluded.version,
        signed=excluded.signed,checked_at=excluded.checked_at",
    )
    .bind(lifetime)
    .bind(&who.address)
    .bind(who.identity.as_slice())
    .bind(version)
    .bind(serde_json::to_vec(list)?)
    .execute(&mut *conn)
    .await?;
    let rows=sqlx::query("SELECT room,admission FROM group_admissions WHERE address=? AND lifetime=? ORDER BY room,leaf")
        .bind(&who.address).bind(lifetime).fetch_all(&mut *conn).await?;
    reflect(conn, rows, version, list, permits).await?;
    Ok(true)
}

/// A remote connection number is valid only for the same canonical account.
/// Read the pinned list under the caller's transaction on every use.
pub(in crate::db) async fn remote_directory(
    conn: &mut SqliteConnection,
    user: i64,
    session: &Session,
) -> anyhow::Result<Option<SignedDeviceList>> {
    let b = session.binding();
    let c = &b.challenge;
    let a = &c.account;
    if user >= 0 || c.home == c.hub || !a.at_home(&c.home) || c.expires <= crate::history::now() {
        return Ok(None);
    }
    let row=sqlx::query_scalar::<_,Vec<u8>>("SELECT l.signed FROM remote_device_lists l
        JOIN remote_members r ON r.address=l.address WHERE r.id=? AND l.address=? AND l.lifetime=? AND l.identity=?
        AND NOT EXISTS (SELECT 1 FROM channels WHERE room_id=? AND local)")
        .bind(user.checked_neg()).bind(&a.address).bind(a.incarnation.0.as_slice()).bind(a.identity.as_slice())
        .bind(&c.room).fetch_optional(conn).await?;
    Ok(row
        .map(|data| serde_json::from_slice(&data))
        .transpose()?
        .filter(|list| b.current(list)))
}

async fn reflect(
    conn: &mut SqliteConnection,
    rows: Vec<sqlx::sqlite::SqliteRow>,
    version: i64,
    list: &SignedDeviceList,
    permits: &permits::Permits,
) -> anyhow::Result<()> {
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
        permits.pause(room);
        if apply(conn, &place, list).await? {
            changed.insert(room.to_owned());
        }
    }
    for room in changed {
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
    #[cfg(test)]
    pub(crate) async fn observe_remote_list(
        &self,
        home: &str,
        who: &hermod_proto::binding::Account,
        list: &SignedDeviceList,
    ) -> anyhow::Result<bool> {
        self.record_remote_list(home, who, list, None).await
    }

    pub(crate) async fn record_remote_list(
        &self,
        home: &str,
        who: &hermod_proto::binding::Account,
        list: &SignedDeviceList,
        binding: Option<(i64, &str)>,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        if !remote(&mut tx, home, who, list, &self.permits).await? {
            return Ok(false);
        }
        // An open with a ticket can precede the first device proof.
        // Recheck its two signatures now that the home, lifetime and
        // identity are known. A capacity row alone confers no rights.
        if let Some((user, room)) = binding {
            if user >= 0
                || !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM remote_members WHERE id=? AND address=?)",
                )
                .bind(user.checked_neg())
                .bind(&who.address)
                .fetch_one(&mut *tx)
                .await?
            {
                return Ok(false);
            }
            // The federation dispatcher also holds its connection and
            // room handlers. Allocate the entire recovery future here,
            // before materializing a private admission or its issuer.
            Box::pin(places::recover(&mut tx, room, Some(user))).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub(crate) async fn observes(&self, room: &str) -> anyhow::Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM public_heads WHERE room=?)")
                .bind(room)
                .fetch_one(&self.pool)
                .await?,
        )
    }
}
