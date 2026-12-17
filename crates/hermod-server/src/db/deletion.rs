//! The account holder's settlement checklist. OPAQUE authenticates a
//! separate short-lived login. An account signature confirms the exact
//! reviewed revision, including decisions completed on another device.
use super::{Db, authority, groups, notices};
use crate::{AppState, history::now};
use anyhow::Context;
use hermod_proto::{
    binding::{Channel, Id},
    control::settlement::{
        AccountDeletionPlan, AssignmentState, DeletionResult, OwnedChannel, OwnedPage, PAGE_SIZE,
    },
    record::Digest,
    wire::{AccountRequest, AccountResult},
};
use sqlx::{Row, SqliteConnection};

const LIFETIME: i64 = 30 * 86400;
const CHANGED: &str = "Account settlement changed. Review your channels again.";

#[derive(Clone, Copy)]
pub(crate) struct Fresh {
    authenticated: std::time::Instant,
    generation: i64,
    challenge: Id,
}

impl Fresh {
    pub(super) fn challenge_for(&self, generation: i64) -> Option<Id> {
        (self.generation == generation && self.current()).then_some(self.challenge)
    }

    pub(crate) fn password(generation: i64) -> Self {
        Self {
            authenticated: std::time::Instant::now(),
            generation,
            challenge: Id::fresh(),
        }
    }
    fn current(&self) -> bool {
        self.authenticated.elapsed() < std::time::Duration::from_secs(300)
    }
}

// Called in the same write that applies a verified new roster or
// retires the channel. A vanished row by itself is never a receipt.
pub(super) async fn settled(
    conn: &mut SqliteConnection,
    room: &str,
    holding: Option<&[u8]>,
    decision: &[u8],
) -> anyhow::Result<()> {
    let steps=sqlx::query("SELECT p.plan,o.holding,h.creation,h.origin,x.revision,c.name
        FROM channels c JOIN authority_heads h ON h.channel=c.id
        JOIN channel_controls x ON x.channel=c.id JOIN channel_owners o ON o.channel=c.id
        JOIN account_lifetimes a ON a.incarnation=o.incarnation JOIN deletion_plans p ON p.account=a.account
        WHERE c.room_id=?1 AND (?2 IS NULL OR o.holding=?2)")
        .bind(room).bind(holding).fetch_all(&mut *conn).await?;
    for step in steps {
        let plan: &[u8] = step.try_get("plan")?;
        let holding: &[u8] = step.try_get("holding")?;
        let creation: &[u8] = step.try_get("creation")?;
        let origin: &[u8] = step.try_get("origin")?;
        let revision: i64 = step.try_get("revision")?;
        let receipt = Digest::of(
            "settled local holding",
            &[
                plan,
                holding,
                creation,
                origin,
                &revision.to_be_bytes(),
                decision,
            ],
        );
        sqlx::query("INSERT INTO deletion_steps(plan,holding,creation,origin,revision,public_name,receipt) VALUES(?,?,?,?,?,?,?)")
            .bind(plan).bind(holding).bind(creation).bind(origin).bind(revision).bind(step.try_get::<Option<&str>,_>("name")?)
            .bind(receipt.0.as_slice()).execute(&mut *conn).await?;
    }
    Ok(())
}

fn channel(row: &sqlx::sqlite::SqliteRow, host: &str) -> anyhow::Result<Channel> {
    Ok(Channel {
        host: host.into(),
        creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
        origin_hash: row.try_get::<&[u8], _>("origin")?.try_into()?,
    })
}

async fn read_index(
    conn: &mut SqliteConnection,
    host: &str,
    user: i64,
    plan: Id,
) -> anyhow::Result<(AccountDeletionPlan, Vec<OwnedChannel>)> {
    let record = sqlx::query(
        "SELECT a.revision,u.name_key FROM users u JOIN account_lifetimes a ON a.account=u.id
        JOIN deletion_plans p ON p.account=u.id WHERE u.id=? AND p.plan=?",
    )
    .bind(user)
    .bind(plan.0.as_slice())
    .fetch_one(&mut *conn)
    .await?;
    let address = format!("{}@{host}", record.try_get::<&str, _>("name_key")?);
    let account = authority::principal(conn, &address, host)
        .await?
        .context(CHANGED)?;
    let revision = record.try_get::<i64, _>("revision")?.try_into()?;
    let mut rows = Vec::new();
    let mut reconciled = true;
    let holdings=sqlx::query("SELECT o.channel,o.holding,o.identity,o.address,o.active,h.host,h.status,h.creation,h.origin,x.revision,c.name,
        d.grant_record FROM channel_owners o JOIN authority_heads h ON h.channel=o.channel
        JOIN channels c ON c.id=h.channel JOIN channel_controls x ON x.channel=h.channel
        LEFT JOIN channel_designations d ON d.holding=o.holding AND d.acceptance IS NULL
        WHERE o.incarnation=?")
        .bind(account.incarnation.0.as_slice()).fetch_all(&mut *conn).await?;
    for item in holdings {
        let mut valid = item.try_get::<bool, _>("active")?
            && item.try_get::<&str, _>("status")? == "verified"
            && item.try_get::<&str, _>("host")? == host
            && item.try_get::<&str, _>("address")? == account.address
            && item.try_get::<&[u8], _>("identity")? == account.identity;
        let holding = Id(item.try_get::<&[u8], _>("holding")?.try_into()?);
        let peers = sqlx::query(
            "SELECT active,address,identity,incarnation FROM channel_owners
            WHERE channel=? AND holding!=? ORDER BY address",
        )
        .bind(item.try_get::<i64, _>("channel")?)
        .bind(holding.0.as_slice())
        .fetch_all(&mut *conn)
        .await?;
        let mut other_owners = Vec::new();
        for peer in peers {
            if !peer.try_get::<bool, _>("active")? {
                valid = false;
                continue;
            }
            other_owners.push(hermod_proto::binding::Account {
                address: peer.try_get("address")?,
                identity: peer.try_get::<&[u8], _>("identity")?.try_into()?,
                incarnation: Id(peer.try_get::<&[u8], _>("incarnation")?.try_into()?),
            });
        }
        let pending = item
            .try_get::<Option<&[u8]>, _>("grant_record")?
            .map(
                serde_json::from_slice::<
                    hermod_proto::record::Signed<hermod_proto::control::OwnerChange>,
                >,
            )
            .transpose()?;
        let state = if !valid {
            reconciled = false;
            AssignmentState::Unknown
        } else if pending
            .as_ref()
            .and_then(|s| s.open(&account.identity))
            .is_some_and(|offer| {
                matches!(
                    offer.change,
                    hermod_proto::control::Change::HandoverOffer { .. }
                )
            })
        {
            AssignmentState::AwaitingConsent
        } else {
            AssignmentState::Active
        };
        rows.push(OwnedChannel {
            holding,
            channel: channel(&item, host)?,
            revision: item.try_get::<i64, _>("revision")?.try_into()?,
            public_name: item.try_get("name")?,
            other_owners,
            state,
        });
    }
    for step in sqlx::query("SELECT holding,creation,origin,revision,public_name,receipt FROM deletion_steps WHERE plan=?")
        .bind(plan.0.as_slice()).fetch_all(&mut *conn).await? {
        rows.push(OwnedChannel{
            holding:Id(step.try_get::<&[u8],_>("holding")?.try_into()?),
            channel:channel(&step,host)?,revision:step.try_get::<i64,_>("revision")?.try_into()?,
            public_name:step.try_get("public_name")?,other_owners:vec![],
            state:AssignmentState::Settled{receipt:Digest(step.try_get::<&[u8],_>("receipt")?.try_into()?)}
        });
    }
    rows.sort_unstable_by_key(|r| r.holding.0);
    let review = AccountDeletionPlan::from_index(account, plan, revision, reconciled, &rows)
        .context(CHANGED)?;
    Ok((review, rows))
}

fn result_key(proof: Digest) -> Digest {
    Digest::of("closed account lookup", &[&proof.0])
}

fn result(decision: DeletionResult) -> AccountResult {
    AccountResult::DeletionResult { decision }
}

impl Db {
    /// One read-only answer. No lookups by account name or request id.
    pub(crate) async fn deletion_result(
        &self,
        proof: Digest,
    ) -> anyhow::Result<Option<AccountResult>> {
        let Some(row) = sqlx::query(
            "SELECT request,receipt FROM deletion_results WHERE lookup=? AND expires>?",
        )
        .bind(result_key(proof).0.as_slice())
        .bind(now())
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(result(DeletionResult::Deleted {
            request: Id(row.try_get::<&[u8], _>("request")?.try_into()?),
            receipt: Id(row.try_get::<&[u8], _>("receipt")?.try_into()?),
        })))
    }

    pub(crate) async fn settlement(
        &self,
        state: &AppState,
        user: i64,
        fresh: Fresh,
        action: AccountRequest,
    ) -> anyhow::Result<Option<AccountResult>> {
        if !fresh.current() {
            return Ok(None);
        }
        let config = &state.config;
        let host = &config.domain;
        let signing = if matches!(action, AccountRequest::DeleteAccount { .. }) {
            Some(crate::federation::keys::signing_key(self, &config.federation, now()).await?)
        } else {
            None
        };
        let mut tx = self.begin_write().await?;
        let at = now();
        let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN account_lifetimes a ON a.account=u.id
            WHERE u.id=? AND NOT a.fenced AND NOT u.pending AND NOT u.disabled AND u.auth_generation=?
            AND u.suspended_until<=? AND u.identity IS NOT NULL)")
            .bind(user).bind(fresh.generation).bind(at).fetch_one(&mut *tx).await?;
        if !valid || !fresh.current() {
            return Ok(None);
        }
        sqlx::query("DELETE FROM deletion_plans WHERE account=? AND touched<=?")
            .bind(user)
            .bind(at - LIFETIME)
            .execute(&mut *tx)
            .await?;
        if let AccountRequest::DeletionPlan { request } = action {
            sqlx::query("INSERT INTO deletion_plans(account,plan,touched) VALUES(?,?,?) ON CONFLICT(account) DO NOTHING")
                .bind(user).bind(request.0.as_slice()).bind(at).execute(&mut *tx).await?;
        }
        let Some(r) =
            sqlx::query("UPDATE deletion_plans SET touched=? WHERE account=? RETURNING plan,nonce")
                .bind(at)
                .bind(user)
                .fetch_optional(&mut *tx)
                .await?
        else {
            return Ok(None);
        };
        let plan = Id(r.try_get::<&[u8], _>("plan")?.try_into()?);
        if let AccountRequest::CancelDeletion { plan: cancel } = action {
            if cancel != plan {
                return Ok(None);
            }
            sqlx::query("DELETE FROM deletion_plans WHERE account=?")
                .bind(user)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(Some(result(DeletionResult::Canceled { plan })));
        }
        let (reviewed, mut rows) = read_index(&mut tx, host, user, plan).await?;
        let digest = Digest::of(
            "account deletion challenge",
            &[
                &fresh.challenge.0,
                r.try_get("nonce")?,
                &reviewed.snapshot.0,
            ],
        );
        let challenge = Id(digest.0[..16].try_into()?);
        let answer = match action {
            AccountRequest::DeletionPlan { .. } => AccountResult::DeletionPlan {
                plan: reviewed,
                challenge,
            },
            AccountRequest::OwnedChannels { page } => {
                if page.plan != plan
                    || page.snapshot != reviewed.snapshot
                    || page.offset > reviewed.total
                {
                    return Ok(None);
                }
                let start = usize::try_from(page.offset)?;
                let end = rows.len().min(start.saturating_add(PAGE_SIZE));
                AccountResult::OwnedPage {
                    page: OwnedPage {
                        query: page,
                        rows: rows.drain(start..end).collect(),
                        total: reviewed.total,
                    },
                }
            }
            AccountRequest::DeleteAccount { confirmation } => {
                let Some(request) = confirmation.confirmed(&reviewed, challenge, &rows) else {
                    return Ok(None);
                };
                // No writer can grant a holding between the snapshot and
                // this check. Rollback releases the fence on any failure.
                let locked=sqlx::query("UPDATE account_lifetimes SET fenced=1 WHERE account=? AND revision=? AND NOT fenced")
                    .bind(user).bind(i64::try_from(reviewed.revision)?).execute(&mut *tx).await?;
                if locked.rows_affected() != 1 || !fresh.current() {
                    return Ok(None);
                }
                Self::check_settled(&mut tx, user).await?;
                let before = sqlx::query_scalar::<_, i64>(
                    "SELECT COALESCE(MAX(sequence),0) FROM member_notices",
                )
                .fetch_one(&mut *tx)
                .await?;
                let (key, signer) = signing.context(CHANGED)?;
                let contacts =
                    groups::terminal::close(&mut tx, user, host, &key, &signer, &self.permits)
                        .await?;
                self.erase(&mut tx, user).await?;
                let receipt = Id::fresh();
                sqlx::query(
                    "INSERT INTO deletion_results(lookup,request,receipt,expires) VALUES(?,?,?,?)",
                )
                .bind(result_key(confirmation.digest()).0.as_slice())
                .bind(request.0.as_slice())
                .bind(receipt.0.as_slice())
                .bind(at + LIFETIME)
                .execute(&mut *tx)
                .await?;
                let messages = notices::ready(&mut tx, before).await?;
                tx.commit().await?;
                for room in contacts {
                    state.rooms.lock().detach(&room);
                }
                state.rooms.lock().stop_paused();
                notices::deliver(state, messages);
                return Ok(Some(result(DeletionResult::Deleted { request, receipt })));
            }
            _ => return Ok(None),
        };
        tx.commit().await?;
        Ok(Some(answer))
    }
}
