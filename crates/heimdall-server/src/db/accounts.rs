//! Account changes made from the apps: a new password that keeps this
//! device logged in, and server invitations.

use heimdall_proto::InviteInfo;
use sqlx::Row;

use super::{AuthError, DEVICE_SECONDS, Db, token_hash};

/// A server invitation just made: what to list it as, and its code, which
/// is shown this once and never stored.
#[derive(Clone)]
pub struct NewInvite {
    pub info: InviteInfo,
    pub code: String,
}

impl std::fmt::Debug for NewInvite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewInvite")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

/// A new invitation code: 128 random bits as base64url, 22 characters,
/// short enough to read out or type.
fn new_code() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the system random number generator works");
    heimdall_proto::to_b64(&bytes)
}

fn invite_from(r: &sqlx::sqlite::SqliteRow) -> InviteInfo {
    InviteInfo {
        id: r.get("id"),
        uses_left: r.get::<i64, _>("uses_left").max(0) as u32,
        used: r.get::<i64, _>("used").max(0) as u32,
        created_at: r.get("created_at"),
        expires_at: r.get("expires_at"),
        by: r.get("by"),
    }
}

const INVITE_COLUMNS: &str =
    "i.id, i.uses_left, i.used, i.created_at, i.expires_at, u.username AS by";

impl Db {
    /// Sets a new password for the account `user_id` (its new OPAQUE
    /// record, which the app made), as [`Db::set_password`] does, but
    /// keeps the device token `keep` (the
    /// device that made the change) logged in with a new token value, so
    /// its certificate and push subscription stay. Every other token goes.
    /// Returns the account's new auth generation, and the new token if
    /// `keep` was one of its device tokens.
    pub async fn change_password(
        &self,
        user_id: i64,
        record: &[u8],
        keep: Option<i64>,
    ) -> Result<(i64, Option<String>), AuthError> {
        let fresh = super::new_secret();
        let run = async {
            let mut tx = self.pool.begin().await?;
            let generation: Option<i64> = sqlx::query_scalar(
                "UPDATE users SET opaque_record = ?, auth_generation = auth_generation + 1
                  WHERE id = ? RETURNING auth_generation",
            )
            .bind(record)
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(generation) = generation else {
                anyhow::bail!("no account {user_id}");
            };
            sqlx::query("DELETE FROM tokens WHERE user_id = ? AND id IS NOT ?")
                .bind(user_id)
                .bind(keep)
                .execute(&mut *tx)
                .await?;
            let kept = match keep {
                Some(id) => {
                    sqlx::query(
                        "UPDATE tokens SET hash = ?, expires_at = unixepoch() + ?
                          WHERE id = ? AND user_id = ? AND kind = 'device'",
                    )
                    .bind(token_hash(&fresh))
                    .bind(DEVICE_SECONDS)
                    .bind(id)
                    .bind(user_id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected()
                        == 1
                }
                None => false,
            };
            tx.commit().await?;
            anyhow::Ok((generation, kept.then_some(fresh)))
        };
        Ok(run.await?)
    }

    /// Drops invitations used up, and expired ones while the clock can be
    /// trusted ([`crate::clock`]).
    async fn drop_dead_invites(&self) -> anyhow::Result<()> {
        sqlx::query(
            "DELETE FROM invites WHERE uses_left <= 0 OR (?1 AND expires_at <= unixepoch())",
        )
        .bind(crate::clock::may_delete_by_time())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Makes a server invitation for `uses` people, lasting `days`, by the
    /// account `by` (`None`: the command line). Only its hash is kept.
    pub async fn create_invite(
        &self,
        by: Option<i64>,
        uses: u32,
        days: u32,
    ) -> anyhow::Result<NewInvite> {
        self.drop_dead_invites().await?;
        let code = new_code();
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO invites (hash, created_by, uses_left, expires_at)
             VALUES (?, ?, ?, unixepoch() + ?) RETURNING id",
        )
        .bind(token_hash(&code))
        .bind(by)
        .bind(i64::from(uses))
        .bind(i64::from(days) * 24 * 60 * 60)
        .fetch_one(&self.pool)
        .await?;
        let sql = format!(
            "SELECT {INVITE_COLUMNS} FROM invites i LEFT JOIN users u ON u.id = i.created_by WHERE i.id = ?"
        );
        let row = sqlx::query(&sql).bind(id).fetch_one(&self.pool).await?;
        Ok(NewInvite {
            info: invite_from(&row),
            code,
        })
    }

    /// Invitations still usable, newest first: those made by `by`, or with
    /// `None` all of them.
    pub async fn invites(&self, by: Option<i64>) -> anyhow::Result<Vec<InviteInfo>> {
        self.drop_dead_invites().await?;
        let sql = format!(
            "SELECT {INVITE_COLUMNS} FROM invites i LEFT JOIN users u ON u.id = i.created_by
              WHERE ?1 IS NULL OR i.created_by = ?1 ORDER BY i.created_at DESC, i.id DESC"
        );
        let rows = sqlx::query(&sql).bind(by).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(invite_from).collect())
    }

    /// Withdraws an invitation: one made by `by`, or with `None` any.
    /// False if there was none such.
    pub async fn revoke_invite(&self, id: i64, by: Option<i64>) -> anyhow::Result<bool> {
        let done =
            sqlx::query("DELETE FROM invites WHERE id = ?1 AND (?2 IS NULL OR created_by = ?2)")
                .bind(id)
                .bind(by)
                .execute(&self.pool)
                .await?;
        self.drop_dead_invites().await?;
        Ok(done.rows_affected() > 0)
    }

    /// The hashes stored for invitations, for tests that check the codes
    /// themselves are not kept.
    #[doc(hidden)]
    pub async fn invite_hashes(&self) -> anyhow::Result<Vec<Vec<u8>>> {
        Ok(sqlx::query_scalar("SELECT hash FROM invites")
            .fetch_all(&self.pool)
            .await?)
    }
}
