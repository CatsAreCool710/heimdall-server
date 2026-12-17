//! Idle time starts at the last accepted path from this admission.
//! Recheck the clock under the same writer as a renewal. A member must
//! still independently corroborate the interval before carrying it.
use super::{live::Live, *};
use crate::{AppState, federation::keys};
use hermod_proto::{
    control::Issuance,
    due::{LEAST_IDLE_DAYS, MOST_IDLE_DAYS},
    federation::ServerKey,
    proposed::{Cause, Evidence, Idle},
};

async fn signing_key(conn: &mut SqliteConnection, id: &str) -> anyhow::Result<Option<ServerKey>> {
    let Some(r) = sqlx::query(
        "SELECT generation,public_key,valid_from,valid_to FROM signing_generations
        WHERE key_id=? AND revoked_at IS NULL",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(ServerKey {
        id: id.into(),
        generation: u64::try_from(r.try_get::<i64, _>("generation")?)?,
        key: r.try_get("public_key")?,
        since: r.try_get("valid_from")?,
        expires: r.try_get("valid_to")?,
    }))
}

pub(super) async fn verified(
    conn: &mut SqliteConnection,
    live: &Live,
    place: &Admission,
    cause: &Cause,
    id: &str,
) -> anyhow::Result<bool> {
    let Some(key) = signing_key(conn, id).await? else {
        return Ok(false);
    };
    let Cause::Idle { observation } = cause else {
        return Ok(false);
    };
    let Some(record) = observation.open(&key.key) else {
        return Ok(false);
    };
    let since = sqlx::query_scalar::<_, i64>(
        "SELECT idle_since FROM group_admissions
        WHERE room=? AND leaf=? AND admission=?",
    )
    .bind(&place.group.room)
    .bind(place.leaf)
    .bind(serde_json::to_vec(place)?)
    .fetch_optional(conn)
    .await?;
    let domain = &live.key.domain;
    Ok(since == Some(record.since)
        && cause.covers_idle(
            place,
            &key.origin(domain),
            Idle::policy(domain, record.days),
            since,
            crate::history::now(),
        ))
}

impl AppState {
    /// An expired check may wait for a trusted clock. Never turn an
    /// unavailable observation into a request for a device to pick targets.
    pub(crate) async fn observe_idle(
        &self,
        room: &str,
        now: i64,
        by_time: bool,
    ) -> anyhow::Result<()> {
        if !by_time {
            return Ok(());
        }
        let days = self.settings().idle_days;
        ensure!(
            (LEAST_IDLE_DAYS..=MOST_IDLE_DAYS).contains(&days),
            "Invalid idle interval"
        );
        let cutoff = now.saturating_sub(i64::from(days) * 86400);
        let (id, signer) = keys::signing_key(&self.db, &self.config.federation, now).await?;
        let mut tx = self.db.begin_write().await?;
        let Some(mut live) = Live::load(&mut tx, room).await? else {
            return Ok(());
        };
        let domain = &self.config.domain;
        let key = signing_key(&mut tx, &id)
            .await?
            .context("Missing observation key")?;
        ensure!(
            &live.key.domain == domain
                && key.valid_at(now)
                && key.key.as_slice() == signer.verifying_key().as_bytes(),
            "Changed observation key"
        );
        let issuer = Issuance {
            domain: domain.clone(),
            generation: key.generation,
            key: id.clone(),
            at: now,
        };
        let rows = sqlx::query(
            "SELECT admission,idle_since FROM group_admissions
            WHERE room=? AND idle_since<=? ORDER BY leaf",
        )
        .bind(room)
        .bind(cutoff)
        .fetch_all(&mut *tx)
        .await?;
        let mut wrote = false;
        for row in rows {
            let source: &[u8] = row.try_get("admission")?;
            let place: Admission = serde_json::from_slice(source)?;
            let since: i64 = row.try_get("idle_since")?;
            ensure!(
                since >= 0 && live.places.contains(&place),
                "Invalid renewal observation"
            );
            let digest = Digest::of("idle occupied admission", &[source]);
            let observation = Signed::sign(
                &Idle {
                    place,
                    since,
                    days,
                    issuer: issuer.clone(),
                    policy: Idle::policy(domain, days),
                },
                &signer,
            )
            .context("Cannot sign observation")?;
            let old = sqlx::query(
                "SELECT r.cause,k.revoked_at FROM removal_causes r
                JOIN signing_generations k ON k.key_id=r.idle_signer
                WHERE r.room=? AND r.digest=?",
            )
            .bind(room)
            .bind(digest.0.as_slice())
            .fetch_optional(&mut *tx)
            .await?;
            let cause_id = if let Some(row) = old {
                if row.try_get::<Option<i64>, _>("revoked_at")?.is_none() {
                    continue;
                }
                serde_json::from_slice::<Evidence>(row.try_get("cause")?)?.id
            } else {
                Id::fresh()
            };
            let evidence = Evidence {
                id: cause_id,
                source: Cause::Idle { observation },
            };
            sqlx::query(
                "INSERT INTO removal_causes(room,digest,source,cause,idle_signer)
                VALUES(?,?,?,?,?) ON CONFLICT(room,digest) DO UPDATE SET
                cause=excluded.cause,idle_signer=excluded.idle_signer",
            )
            .bind(room)
            .bind(digest.0.as_slice())
            .bind(source)
            .bind(serde_json::to_vec(&evidence)?)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
            wrote = true;
        }
        if wrote {
            self.db.permits.pause(room);
            live.bump(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
