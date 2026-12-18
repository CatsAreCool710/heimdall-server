//! Review and re-check every holding inside the identity writer.
//! A matching address alone never restores an inactive assignment.
use super::*;
use crate::db::{groups, succession};
use anyhow::{Context, ensure};
use hermod_proto::{
    control::AccountStanding,
    identity::{Continuation, Effect, Mode, Outcome, Replace, Review},
    moderation::Level,
};

const STALE: &str = "Review your channels again.";

pub(in crate::db) async fn review(
    conn: &mut SqliteConnection,
    host: &str,
    account: &Account,
    mode: Mode,
    suspended: bool,
) -> anyhow::Result<Vec<Effect>> {
    let mut effects = Vec::new();
    let rows = sqlx::query(
        "SELECT c.room_id,o.holding FROM channel_owners o JOIN channels c ON o.channel=c.id
        WHERE o.incarnation=? ORDER BY o.holding",
    )
    .bind(account.incarnation.0.as_slice())
    .fetch_all(&mut *conn)
    .await?;
    for row in rows {
        let room: &str = row.try_get("room_id")?;
        let holding = Id(row.try_get::<&[u8], _>("holding")?.try_into()?);
        let live = Live::load(conn, room, host, holding)
            .await?
            .context(STALE)?;
        let admins = live
            .state
            .admins_at(None, host, live.head.private)
            .context(STALE)?;
        ensure!(
            live.assignment.owner == *account
                && admins
                    .roster
                    .admin(&account.identity)
                    .is_some_and(|a| a.level == Level::Owner
                        && hermod_proto::same_address(&a.address, &account.address)),
            STALE
        );
        let outcome = if mode == Mode::Linked {
            Outcome::Continue
        } else if admins
            .roster
            .admins
            .iter()
            .filter(|a| a.level == Level::Owner)
            .count()
            > 1
        {
            Outcome::LeaveCoowners
        } else if live.head.private && suspended {
            Outcome::Delete
        } else {
            match succession::designation(conn, &live.head, live.id, holding, account).await? {
                (None, None) => Outcome::Delete,
                (Some(grant), Some(place)) => {
                    let (successor, _, _) = succession::nominee(&grant, account)?;
                    ensure!(
                        place.valid(&live.head.channel, live.head.private, &successor)?,
                        STALE
                    );
                    Outcome::Pass {
                        successor,
                        grant: grant.digest(),
                    }
                }
                _ => anyhow::bail!(STALE),
            }
        };
        effects.push(Effect {
            holding,
            authority: live.head,
            outcome,
        });
    }
    Ok(effects)
}

pub(in crate::db) struct Checked {
    live: Live,
    room: String,
    continuation: Continuation,
}

impl Db {
    /// The account's old signature binds a single holding to the
    /// two-key consent. This never makes a new roster effective.
    pub(crate) async fn stage_identity(
        &self,
        session: &crate::Session<'_>,
        host: &str,
        proof: &hermod_proto::identity::Proof,
        continuation: &Continuation,
    ) -> anyhow::Result<Digest> {
        let device = session.key_device.context(STALE)?;
        ensure!(session.first_party, STALE);
        let mut tx = self.begin_write().await?;
        let row = sqlx::query(
            "SELECT a.incarnation,a.revision FROM account_lifetimes a
            JOIN devices d ON d.user_id=a.account WHERE a.account=? AND NOT a.fenced
            AND d.id=? AND d.token_id IS ?",
        )
        .bind(session.user_id)
        .bind(device)
        .bind(session.device_token)
        .fetch_one(&mut *tx)
        .await?;
        let owner = principal(
            &mut tx,
            &hermod_proto::address_key(session.name, host),
            host,
        )
        .await?
        .context(STALE)?;
        let signed = proof.consent.open(&proof.next).context(STALE)?;
        let approval = continuation.approval.open(&owner.identity).context(STALE)?;
        ensure!(
            owner.incarnation.0 == row.try_get::<&[u8], _>("incarnation")?
                && signed.revision == u64::try_from(row.try_get::<i64, _>("revision")?)?
                && approval.authority.channel.host == host,
            STALE
        );
        let checked = verify(
            &mut tx,
            &owner,
            signed.operation,
            proof,
            &Effect {
                holding: approval.holding,
                authority: approval.authority,
                outcome: Outcome::Continue,
            },
            continuation.clone(),
        )
        .await?;
        let bytes = serde_json::to_vec(&checked.continuation)?;
        let at = crate::history::now();
        let saved = sqlx::query(
            "INSERT INTO identity_staging(holding,consent,device,continuation,expires)
             VALUES(?,?,?,?,?) ON CONFLICT(holding) DO UPDATE SET
             consent=excluded.consent,device=excluded.device,continuation=excluded.continuation,
             expires=CASE WHEN consent=excluded.consent AND expires>? THEN expires ELSE excluded.expires END
             WHERE consent!=excluded.consent OR expires<=? OR
             (device=excluded.device AND continuation=excluded.continuation)")
            .bind(approval.holding.0.as_slice()).bind(approval.consent.0.as_slice()).bind(device)
            .bind(bytes).bind(at+hermod_proto::objects::STAGING_SECONDS).bind(at).bind(at)
            .execute(&mut *tx).await?;
        ensure!(saved.rows_affected() == 1, STALE);
        tx.commit().await?;
        Ok(continuation.approval.digest())
    }
}

pub(in crate::db) async fn check(
    conn: &mut SqliteConnection,
    review: &Review,
    change: &Replace,
    device: &str,
    at: i64,
) -> anyhow::Result<Vec<Checked>> {
    let mut checked = Vec::new();
    if review.mode == Mode::Linked {
        for effect in &review.holdings {
            let bytes: Vec<u8> = sqlx::query_scalar(
                "SELECT continuation FROM identity_staging
                WHERE holding=? AND consent=? AND device=? AND expires>?",
            )
            .bind(effect.holding.0.as_slice())
            .bind(change.proof.consent.digest().0.as_slice())
            .bind(device)
            .bind(at)
            .fetch_one(&mut *conn)
            .await?;
            checked.push(
                verify(
                    conn,
                    &review.account,
                    review.operation,
                    &change.proof,
                    effect,
                    serde_json::from_slice(&bytes)?,
                )
                .await?,
            );
        }
    }
    Ok(checked)
}

async fn verify(
    conn: &mut SqliteConnection,
    owner: &Account,
    operation: Id,
    proof: &hermod_proto::identity::Proof,
    effect: &Effect,
    continuation: Continuation,
) -> anyhow::Result<Checked> {
    let room:String=sqlx::query_scalar("SELECT c.room_id FROM channels c JOIN channel_owners o ON o.channel=c.id WHERE o.holding=?")
        .bind(effect.holding.0.as_slice()).fetch_one(&mut *conn).await?;
    let host = &effect.authority.channel.host;
    let live = Live::load(conn, &room, host, effect.holding)
        .await?
        .context(STALE)?;
    let admins = live
        .state
        .admins_at(None, host, live.head.private)
        .context(STALE)?;
    let current = Current {
        authority: &live.head,
        room: &room,
        roster: live.state.rosters.last().context(STALE)?,
        policy: live.state.policy.as_ref(),
        effective: &admins.roster.admins,
        assignment: &live.assignment,
    };
    ensure!(
        live.head == effect.authority
            && live.assignment.owner == *owner
            && current.renews(proof, operation, &continuation),
        STALE
    );
    Ok(Checked {
        live,
        room,
        continuation,
    })
}

impl Checked {
    /// The identity trigger has made every old holding inactive.
    /// Restore only this pre-verified link, with its exact prior key.
    pub(in crate::db) async fn install(
        self,
        conn: &mut SqliteConnection,
        event: &Signed<AccountStanding>,
        signer: &str,
        next: &[u8; 32],
        permits: &groups::permits::Permits,
    ) -> anyhow::Result<()> {
        let Self {
            live,
            room,
            continuation,
        } = self;
        let revision = i64::try_from(live.head.revision)?;
        let host = &live.head.channel.host;
        let mut state = live.state;
        sqlx::query("INSERT INTO ownership_changes(channel,revision,proof) VALUES(?,?,?)")
            .bind(live.id)
            .bind(revision)
            .bind(serde_json::to_vec(&(&state, event, &continuation))?)
            .execute(&mut *conn)
            .await?;
        let roster = &continuation.next.roster;
        if state.inheritance.is_some() {
            if live.head.private {
                super::index_continuation(conn, live.id, revision, &room, &state, Some(signer))
                    .await?;
            }
            sqlx::query("UPDATE conditional_roles SET continued_at=? WHERE channel=? AND continued_at IS NULL")
                .bind(revision).bind(live.id).execute(&mut *conn).await?;
            sqlx::query("UPDATE owner_departures SET continued_at=? WHERE channel=? AND continued_at IS NULL")
                .bind(revision).bind(live.id).execute(&mut *conn).await?;
            state.inheritance = None;
            state.rosters = vec![roster.clone()];
            sqlx::query("UPDATE authority_heads SET transition=NULL,roster=? WHERE channel=?")
                .bind(roster.hash().as_slice())
                .bind(live.id)
                .execute(&mut *conn)
                .await?;
        } else {
            ensure!(state.extend(roster.clone()), STALE);
            state.trim();
        }
        state.policy = continuation.next.rules.clone();
        let holding = live.assignment.holding.0;
        sqlx::query("DELETE FROM channel_designations WHERE holding=?")
            .bind(holding.as_slice())
            .execute(&mut *conn)
            .await?;
        let restored = sqlx::query(
            "UPDATE channel_owners SET identity=?,active=1
            WHERE holding=? AND identity=? AND NOT active AND incarnation=?",
        )
        .bind(next.as_slice())
        .bind(holding.as_slice())
        .bind(live.assignment.owner.identity.as_slice())
        .bind(live.assignment.owner.incarnation.0.as_slice())
        .execute(&mut *conn)
        .await?;
        ensure!(restored.rows_affected() == 1, STALE);
        sqlx::query("UPDATE channels SET state=? WHERE id=?")
            .bind(serde_json::to_string(&state)?)
            .bind(live.id)
            .execute(&mut *conn)
            .await?;
        index(conn, &room, host).await?;
        ensure!(verified(conn, &room).await?, STALE);
        groups::channels::access_changed(conn, &room, permits).await?;
        notices::record(conn, &room, Some(MemberReason::Ownership)).await?;
        Ok(())
    }
}
