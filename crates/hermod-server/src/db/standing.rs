//! Store the home server's signed standing beside each restriction.
//! A release cites its own hold, not whichever event happened last.
use super::{authority, groups};
use anyhow::{Context, ensure};
use hermod_proto::{
    binding::{Account, Id},
    control::{AccountStanding, Issuance, Progress, Standing},
    record::Signed,
};
use sqlx::{Row, SqliteConnection};

pub(super) struct Issuer<'a> {
    pub domain: &'a str,
    pub id: &'a str,
    pub signer: &'a ed25519_dalek::SigningKey,
    pub now: i64,
}

async fn read(
    conn: &mut SqliteConnection,
    who: &Account,
    domain: &str,
    event: Option<Id>,
    now: i64,
) -> anyhow::Result<Option<AccountStanding>> {
    let Some(r) = sqlx::query(
        "SELECT event,sequence,signed,signer FROM signed_standing
        WHERE lifetime=?1 AND (?2 IS NULL OR event=?2) ORDER BY sequence DESC LIMIT 1",
    )
    .bind(who.incarnation.0.as_slice())
    .bind(event.as_ref().map(|e| e.0.as_slice()))
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let key = groups::signing_key(conn, r.try_get("signer")?)
        .await?
        .context("Unknown account signing key")?;
    let signed: Signed<AccountStanding> = serde_json::from_slice(r.try_get("signed")?)?;
    let body = signed
        .open(&key.key)
        .context("Invalid standing signature")?;
    ensure!(
        (if event.is_some() {
            body.account.incarnation == who.incarnation && body.account.address == who.address
        } else {
            body.following_account().as_ref() == Some(who)
        }) && body.event.0 == r.try_get::<&[u8], _>("event")?
            && body.sequence == u64::try_from(r.try_get::<i64, _>("sequence")?)?
            && key.origin(domain).issued(&body.issuer, now),
        "Inconsistent account standing"
    );
    Ok(Some(body))
}

/// Resolve the closing account's timed suspension inside the same write.
/// A channel exception and a separate disable are independent. Only a
/// matching signed hold may suppress succession.
pub(super) async fn suspension_at_closure(
    conn: &mut SqliteConnection,
    closed: &AccountStanding,
) -> anyhow::Result<Option<AccountStanding>> {
    let at = closed.issuer.at;
    let row = sqlx::query(
        "SELECT u.suspended_until,f.event,f.until_at FROM users u
        JOIN account_lifetimes l ON l.account=u.id
        LEFT JOIN account_freezes f ON f.lifetime=l.incarnation AND f.kind='suspended'
        WHERE l.incarnation=? AND l.fenced",
    )
    .bind(closed.account.incarnation.0.as_slice())
    .fetch_one(&mut *conn)
    .await?;
    let end: i64 = row.try_get("suspended_until")?;
    let hold: Option<i64> = row.try_get("until_at")?;
    if end <= at && hold.is_none_or(|until| until <= at) {
        return Ok(None);
    }
    ensure!(hold == Some(end), "Inconsistent account suspension");
    let event = Id(row.try_get::<&[u8], _>("event")?.try_into()?);
    let active = read(
        conn,
        &closed.account,
        &closed.issuer.domain,
        Some(event),
        at,
    )
    .await?
    .context("Missing signed suspension")?;
    ensure!(
        active.suspends_at(at)
            && active.sequence < closed.sequence
            && active.standing == (Standing::Suspended { until: Some(end) }),
        "Invalid closing suspension"
    );
    Ok(Some(active))
}

impl Issuer<'_> {
    pub(super) async fn sign(
        &self,
        conn: &mut SqliteConnection,
        who: &Account,
        event: Id,
        state: Standing,
    ) -> anyhow::Result<Signed<AccountStanding>> {
        let key = groups::signing_key(conn, self.id)
            .await?
            .context("No signing key")?;
        ensure!(
            key.key.as_slice() == self.signer.verifying_key().as_bytes() && key.valid_at(self.now),
            "Changed account signing key"
        );
        let last = read(conn, who, self.domain, None, self.now).await?;
        let active = if let Standing::Resumed { hold } = &state {
            ensure!(
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM account_freezes WHERE event=? AND lifetime=?)"
                )
                .bind(hold.0.as_slice())
                .bind(who.incarnation.0.as_slice())
                .fetch_one(&mut *conn)
                .await?,
                "Restriction already released"
            );
            read(conn, who, self.domain, Some(*hold), self.now).await?
        } else {
            None
        };
        let previous = last.as_ref().map_or(0, |s| s.sequence);
        let sequence = previous
            .checked_add(1)
            .context("Standing counter exhausted")?;
        let value = AccountStanding {
            issuer: Issuance {
                domain: self.domain.into(),
                generation: key.generation,
                key: self.id.into(),
                at: self.now,
            },
            account: who.clone(),
            sequence,
            event,
            standing: state,
        };
        let signed = Signed::sign(&value, self.signer).context("Cannot sign account status")?;
        ensure!(
            signed.advance(
                &key.origin(self.domain),
                who,
                last.as_ref(),
                active.as_ref(),
                self.now
            ) == Progress::Next(value.clone()),
            "Account status is out of order"
        );
        let written=sqlx::query("UPDATE account_lifetimes SET standing_sequence=? WHERE incarnation=? AND standing_sequence=?")
            .bind(i64::try_from(sequence)?).bind(who.incarnation.0.as_slice()).bind(i64::try_from(previous)?)
            .execute(&mut *conn).await?;
        ensure!(written.rows_affected() == 1, "Account status changed");
        sqlx::query("INSERT INTO signed_standing(lifetime,sequence,event,identity,signer,issued,signed) VALUES(?,?,?,?,?,?,?)")
            .bind(who.incarnation.0.as_slice()).bind(i64::try_from(sequence)?).bind(event.0.as_slice())
            .bind(who.identity.as_slice()).bind(self.id).bind(self.now).bind(serde_json::to_vec(&signed)?).execute(&mut *conn).await?;
        super::routes::forward(conn, self, &value, &signed).await?;
        Ok(signed)
    }

    pub(super) async fn change(
        &self,
        conn: &mut SqliteConnection,
        username: &str,
        lifetime: &[u8],
        kind: &str,
        start: bool,
        until: Option<i64>,
    ) -> anyhow::Result<Id> {
        let event = Id::fresh();
        let Some(who) = authority::principal(
            conn,
            &hermod_proto::address_key(username, self.domain),
            self.domain,
        )
        .await?
        else {
            // A login without an identity has no signed memberships.
            return Ok(event);
        };
        ensure!(who.incarnation.0 == lifetime, "Account changed");
        if let Some(old) = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT event FROM account_freezes WHERE lifetime=? AND kind=?",
        )
        .bind(lifetime)
        .bind(kind)
        .fetch_optional(&mut *conn)
        .await?
        {
            let hold = Id(old.as_slice().try_into()?);
            if read(conn, &who, self.domain, Some(hold), self.now)
                .await?
                .is_some()
            {
                self.sign(conn, &who, Id::fresh(), Standing::Resumed { hold })
                    .await?;
            }
        }
        if start {
            let state = if kind == "disabled" {
                Standing::Disabled
            } else {
                Standing::Suspended { until }
            };
            self.sign(conn, &who, event, state).await?;
        }
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Db, RestrictionBy};

    #[tokio::test]
    async fn reversible_restrictions_create_no_terminal_record_or_removal() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let sam = db.create_user("Sam", "sam password").await?;
        let secret = hermod_e2ee::AccountSecret::generate();
        db.set_identity(sam.id, &secret.identity_info()).await?;
        db.note_member("den", sam.id).await?;
        assert!(
            db.suspend(
                RestrictionBy::fixture(),
                "Sam",
                crate::history::now() + 3600,
                "a while"
            )
            .await?
        );
        assert!(
            db.set_disabled(RestrictionBy::fixture(), "Sam", true)
                .await?
        );
        assert!(db.dues("den").await?.is_empty());
        assert!(db.is_member("den", sam.id).await?);
        for sql in [
            "SELECT count(*) FROM closed_lifetimes",
            "SELECT count(*) FROM removal_causes",
            "SELECT count(*) FROM sqlite_master WHERE name='account_closures'",
        ] {
            assert_eq!(
                sqlx::query_scalar::<_, i64>(sql)
                    .fetch_one(&db.pool)
                    .await?,
                0
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_signed_release_names_the_suspension_even_if_a_disable_intervened()
    -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let kim = db.create_user("Kim", "a password").await?;
        let secret = hermod_e2ee::AccountSecret::generate();
        db.set_identity(kim.id, &secret.identity_info()).await?;
        let operator = RestrictionBy::fixture;
        let who = db
            .local_principal("kim@example.org", "example.org")
            .await?
            .unwrap();
        let now = crate::history::now();
        assert!(
            db.suspend(operator(), "Kim", now + 3600, "private reason")
                .await?
        );
        assert!(db.set_disabled(operator(), "Kim", true).await?);
        assert!(
            db.unsuspend(operator(), "Kim", crate::history::now())
                .await?
        );
        assert!(db.find_user("Kim").await?.unwrap().disabled);
        assert!(db.set_disabled(operator(), "Kim", false).await?);
        let events =
            sqlx::query_scalar::<_, Vec<u8>>("SELECT event FROM signed_standing ORDER BY sequence")
                .fetch_all(&db.pool)
                .await?;
        assert_eq!(events.len(), 4);
        let mut conn = db.pool.acquire().await?;
        let mut states = Vec::new();
        for (i, raw) in events.iter().enumerate() {
            let verified = read(
                &mut conn,
                &who,
                "example.org",
                Some(Id(raw.as_slice().try_into()?)),
                crate::history::now(),
            )
            .await?
            .unwrap();
            assert_eq!(verified.sequence, i as u64 + 1);
            states.push(verified);
        }
        assert_eq!(
            states[0].standing,
            Standing::Suspended {
                until: Some(now + 3600)
            }
        );
        assert_eq!(states[1].standing, Standing::Disabled);
        assert_eq!(
            states[2].standing,
            Standing::Resumed {
                hold: states[0].event
            }
        );
        assert_eq!(
            states[3].standing,
            Standing::Resumed {
                hold: states[1].event
            }
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM admin_actions WHERE detail=''")
                .fetch_one(&mut *conn)
                .await?,
            4
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM account_freezes")
                .fetch_one(&mut *conn)
                .await?,
            0
        );
        Ok(())
    }
}
