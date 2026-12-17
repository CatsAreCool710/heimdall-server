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

pub(in crate::db) struct Checked<'a> {
    live: Live,
    room: String,
    continuation: &'a Continuation,
}

pub(in crate::db) async fn check<'a>(
    conn: &mut SqliteConnection,
    review: &Review,
    change: &'a Replace,
) -> anyhow::Result<Vec<Checked<'a>>> {
    let mut checked = Vec::new();
    for (effect, continuation) in review.holdings.iter().zip(&change.holdings) {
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
                && live.assignment.owner == review.account
                && current.renews(&change.proof, review.operation, continuation),
            STALE
        );
        checked.push(Checked {
            live,
            room,
            continuation,
        });
    }
    Ok(checked)
}

impl Checked<'_> {
    /// The identity trigger has made every old holding inactive.
    /// Restore only this pre-verified link, with its exact prior key.
    pub(in crate::db) async fn install(
        self,
        conn: &mut SqliteConnection,
        event: &Signed<AccountStanding>,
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
            .bind(serde_json::to_vec(&(&state, event, continuation))?)
            .execute(&mut *conn)
            .await?;
        let roster = &continuation.next.roster;
        if state.inheritance.is_some() {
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
