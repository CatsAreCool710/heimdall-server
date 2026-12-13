//! What the server's staff do to accounts short of disabling them:
//! suspensions, keeping an account out of public channels, and warnings
//! that wait for their account.

use sqlx::Row;

use super::Db;

/// A warning that waits for its account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingWarning {
    pub id: i64,
    pub user_id: i64,
    pub at: i64,
    pub text: String,
}

impl Db {
    /// Suspends an account until `until` (Unix time), with what the
    /// staff said. False if there is no such account.
    pub async fn suspend(&self, username: &str, until: i64, reason: &str) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET suspended_until = ?, suspended_reason = ?
              WHERE name_key = ? AND pending = 0",
        )
        .bind(until)
        .bind(reason)
        .bind(heimdall_proto::user_key(username))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Ends an account's suspension. False if it was not suspended at
    /// `now`, or there is no such account.
    pub async fn unsuspend(&self, username: &str, now: i64) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET suspended_until = 0, suspended_reason = ''
              WHERE name_key = ? AND pending = 0 AND suspended_until > ?",
        )
        .bind(heimdall_proto::user_key(username))
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Keeps an account out of public channels, or lets it back in.
    /// False if that changed nothing.
    pub async fn set_restricted(&self, username: &str, restricted: bool) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET restricted = ?1 WHERE name_key = ?2 AND pending = 0 AND restricted != ?1",
        )
        .bind(restricted as i64)
        .bind(heimdall_proto::user_key(username))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Whether an account is local to this server, and whether the
    /// server's admins set that. Neither for an account that is gone.
    pub async fn local_account(&self, user_id: i64) -> anyhow::Result<(bool, bool)> {
        let row: Option<(i64, i64)> =
            sqlx::query_as("SELECT local_only, local_locked FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map_or((false, false), |(on, locked)| (on != 0, locked != 0)))
    }

    /// Whether an account is local to this server.
    pub async fn is_local_account(&self, user_id: i64) -> anyhow::Result<bool> {
        Ok(self.local_account(user_id).await?.0)
    }

    /// Makes an account local to this server, or lets it reach other
    /// servers again. `locked` says the admins set it: the person cannot
    /// change it then. Says whether anything changed.
    pub async fn set_local_account(
        &self,
        user_id: i64,
        on: bool,
        locked: bool,
    ) -> anyhow::Result<bool> {
        let locked = on && locked;
        let done = sqlx::query(
            "UPDATE users SET local_only = ?1, local_locked = ?2
              WHERE id = ?3 AND (local_only != ?1 OR local_locked != ?2)",
        )
        .bind(on as i64)
        .bind(locked as i64)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The local accounts among `ids`, each with whether the admins set
    /// it.
    pub async fn local_accounts_among(
        &self,
        ids: &[i64],
    ) -> anyhow::Result<std::collections::HashMap<i64, bool>> {
        let mut found = std::collections::HashMap::new();
        // Well under what one statement may bind.
        for some in ids.chunks(500) {
            let mut query = sqlx::QueryBuilder::new(
                "SELECT id, local_locked FROM users WHERE local_only != 0 AND id IN (",
            );
            let mut list = query.separated(", ");
            for id in some {
                list.push_bind(*id);
            }
            query.push(")");
            let rows: Vec<(i64, i64)> = query.build_query_as().fetch_all(&self.pool).await?;
            found.extend(rows.into_iter().map(|(id, locked)| (id, locked != 0)));
        }
        Ok(found)
    }

    /// Whether an account of this server is kept out of public channels.
    pub async fn is_restricted(&self, user_id: i64) -> anyhow::Result<bool> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT restricted FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .is_some_and(|r| r != 0),
        )
    }

    /// The accounts of this server kept out of public channels, by id.
    pub async fn restricted_ids(&self) -> anyhow::Result<Vec<i64>> {
        Ok(
            sqlx::query_scalar("SELECT id FROM users WHERE restricted != 0")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Keeps an account of another server (`address`, its full address)
    /// out of the public channels this server hosts, or lets it back
    /// in. False if that changed nothing.
    pub async fn set_restricted_remote(
        &self,
        address: &str,
        restricted: bool,
    ) -> anyhow::Result<bool> {
        let address = heimdall_proto::account_key(address);
        let done = if restricted {
            sqlx::query("INSERT OR IGNORE INTO restricted_remote (address, at) VALUES (?, ?)")
                .bind(&address)
                .bind(crate::history::now())
                .execute(&self.pool)
                .await?
        } else {
            sqlx::query("DELETE FROM restricted_remote WHERE address = ?")
                .bind(&address)
                .execute(&self.pool)
                .await?
        };
        Ok(done.rows_affected() > 0)
    }

    /// Whether an account of another server is kept out of the public
    /// channels this server hosts.
    pub async fn is_restricted_remote(&self, address: &str) -> anyhow::Result<bool> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT 1 FROM restricted_remote WHERE address = ?")
                .bind(heimdall_proto::account_key(address))
                .fetch_optional(&self.pool)
                .await?
                .is_some(),
        )
    }

    /// The accounts of other servers kept out of the public channels
    /// this server hosts.
    pub async fn restricted_remote(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT address FROM restricted_remote ORDER BY address")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Which of `rooms` are public channels of this server.
    pub async fn public_channels_among(&self, rooms: &[String]) -> anyhow::Result<Vec<String>> {
        let mut public = Vec::new();
        for room in rooms {
            let named: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM channels WHERE room_id = ? AND name IS NOT NULL")
                    .bind(room)
                    .fetch_optional(&self.pool)
                    .await?;
            if named.is_some() {
                public.push(room.clone());
            }
        }
        Ok(public)
    }

    /// Keeps a warning for an account until it has it. Returns its id.
    pub async fn add_warning(&self, user_id: i64, at: i64, text: &str) -> anyhow::Result<i64> {
        let done = sqlx::query("INSERT INTO warnings (user_id, at, text) VALUES (?, ?, ?)")
            .bind(user_id)
            .bind(at)
            .bind(text)
            .execute(&self.pool)
            .await?;
        Ok(done.last_insert_rowid())
    }

    /// The warnings that wait: for one account, or for all, oldest
    /// first.
    pub async fn waiting_warnings(
        &self,
        user_id: Option<i64>,
    ) -> anyhow::Result<Vec<WaitingWarning>> {
        let rows = sqlx::query(
            "SELECT id, user_id, at, text FROM warnings
              WHERE ?1 IS NULL OR user_id = ?1 ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| WaitingWarning {
                id: r.get("id"),
                user_id: r.get("user_id"),
                at: r.get("at"),
                text: r.get("text"),
            })
            .collect())
    }

    /// The account has a warning: it is deleted.
    pub async fn warning_told(&self, id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM warnings WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// What the record of staff actions holds about an account or
    /// channel, newest first: at most `most` entries.
    pub async fn audit_about(
        &self,
        about: &str,
        most: u32,
    ) -> anyhow::Result<Vec<super::AuditEntry>> {
        let mut all = self.audit_list(0).await?;
        all.retain(|e| heimdall_proto::same_address(&e.about, about));
        all.reverse();
        all.truncate(most as usize);
        Ok(all)
    }
}
