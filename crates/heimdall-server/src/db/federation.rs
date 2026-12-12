//! What federation keeps: this server's signing keys, the servers it has
//! talked to, and the allow and block lists the operator set with the
//! command line.

use sqlx::Row;

use super::Db;

/// Raised by every change the command line makes to federation, so the
/// running server reads it again ([`Db::federation_generation`]).
const GENERATION: &str = "federation_generation";

/// Set when the server is to tell other servers that its keys changed
/// ([`Db::ask_federation_announce`]).
const ANNOUNCE: &str = "federation_announce";

/// One of this server's signing keys, as kept.
#[derive(Clone)]
pub struct StoredKey {
    pub id: String,
    /// The Ed25519 seed.
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub retired_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

impl std::fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the secret.
        f.debug_struct("StoredKey")
            .field("id", &self.id)
            .field("expires_at", &self.expires_at)
            .field("retired_at", &self.retired_at)
            .field("revoked_at", &self.revoked_at)
            .finish_non_exhaustive()
    }
}

/// A server this one has talked to, as kept.
#[derive(Debug, Clone)]
pub struct StoredPeer {
    pub domain: String,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Its federation object as last fetched (JSON).
    pub info: Option<String>,
    pub fetched_at: i64,
    /// The Unix hour the counts are for.
    pub hour: i64,
    pub requests_in: i64,
    pub requests_out: i64,
    pub refused: i64,
}

impl StoredPeer {
    /// The ids of the signing keys its discovery document listed when it
    /// was last fetched.
    pub fn key_ids(&self) -> Vec<String> {
        self.info
            .as_deref()
            .and_then(|info| {
                serde_json::from_str::<heimdall_proto::federation::FederationInfo>(info).ok()
            })
            .map(|info| info.keys.into_iter().map(|k| k.id).collect())
            .unwrap_or_default()
    }
}

/// What one hour's traffic with a peer came to, to be added to what is
/// kept ([`Db::federation_count`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    pub requests_in: i64,
    pub requests_out: i64,
    pub refused: i64,
}

impl Db {
    // --- signing keys -----------------------------------------------------

    /// Every signing key kept, newest first; of two made in the same
    /// second, the one made last.
    pub async fn federation_keys(&self) -> anyhow::Result<Vec<StoredKey>> {
        let rows = sqlx::query(
            "SELECT id, secret, public, created_at, expires_at, retired_at, revoked_at
             FROM federation_keys ORDER BY created_at DESC, rowid DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| StoredKey {
                id: r.get("id"),
                secret: r.get("secret"),
                public: r.get("public"),
                created_at: r.get("created_at"),
                expires_at: r.get("expires_at"),
                retired_at: r.get("retired_at"),
                revoked_at: r.get("revoked_at"),
            })
            .collect())
    }

    /// Keeps a new signing key.
    pub async fn add_federation_key(&self, key: &StoredKey) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO federation_keys (id, secret, public, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&key.id)
        .bind(&key.secret)
        .bind(&key.public)
        .bind(key.created_at)
        .bind(key.expires_at)
        .execute(&self.pool)
        .await?;
        self.bump_federation().await
    }

    /// Key `id` stops signing at `at`, unless it stops sooner already,
    /// and stops being accepted at `expires_at` if that is sooner than it
    /// would have.
    pub async fn retire_federation_key(
        &self,
        id: &str,
        at: i64,
        expires_at: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE federation_keys
             SET retired_at = COALESCE(retired_at, ?2), expires_at = MIN(expires_at, ?3)
             WHERE id = ?1",
        )
        .bind(id)
        .bind(at)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        self.bump_federation().await
    }

    /// Revokes key `id` at `now`. False if there is no such key, or it
    /// was revoked already.
    pub async fn revoke_federation_key(&self, id: &str, now: i64) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE federation_keys SET revoked_at = ?2, retired_at = COALESCE(retired_at, ?2)
             WHERE id = ?1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0;
        self.bump_federation().await?;
        Ok(done)
    }

    /// Drops keys that expired before `expired_before` and were not
    /// revoked, and revoked ones revoked before `revoked_before`: nothing
    /// they signed is accepted any more, and they have been listed as
    /// revoked long enough.
    pub async fn sweep_federation_keys(
        &self,
        expired_before: i64,
        revoked_before: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "DELETE FROM federation_keys
             WHERE (revoked_at IS NULL AND expires_at < ?1)
                OR (revoked_at IS NOT NULL AND revoked_at < ?2)",
        )
        .bind(expired_before)
        .bind(revoked_before)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // --- changes from the command line -------------------------------------

    /// Asks the server to tell the servers it talks to that its keys
    /// changed: now if it runs, when it starts if not.
    pub async fn ask_federation_announce(&self) -> anyhow::Result<()> {
        self.set_setting(ANNOUNCE, "1").await?;
        self.bump_federation().await
    }

    /// Whether that was asked; it is no longer.
    pub async fn take_federation_announce(&self) -> anyhow::Result<bool> {
        let asked = self.setting(ANNOUNCE).await?.is_some();
        if asked {
            self.delete_setting(ANNOUNCE).await?;
        }
        Ok(asked)
    }

    /// Goes up with every change to federation's keys and lists, so a
    /// running server knows to read them again.
    pub async fn federation_generation(&self) -> anyhow::Result<u64> {
        Ok(self
            .setting(GENERATION)
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    async fn bump_federation(&self) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES (?1, '1')
             ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
        )
        .bind(GENERATION)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // --- the operator's lists ---------------------------------------------

    /// The domains allowed and the domains blocked with the command line.
    pub async fn federation_policy(&self) -> anyhow::Result<(Vec<String>, Vec<String>)> {
        let rows = sqlx::query("SELECT domain, action FROM federation_policy ORDER BY domain")
            .fetch_all(&self.pool)
            .await?;
        let (mut allow, mut block) = (Vec::new(), Vec::new());
        for row in rows {
            let domain: String = row.get("domain");
            match row.get::<String, _>("action").as_str() {
                "allow" => allow.push(domain),
                _ => block.push(domain),
            }
        }
        Ok((allow, block))
    }

    /// Allows (`block` false) or blocks `domain`, replacing what the
    /// command line said of it before.
    pub async fn set_federation_policy(&self, domain: &str, block: bool) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO federation_policy (domain, action, at) VALUES (?1, ?2, ?3)
             ON CONFLICT(domain) DO UPDATE SET action = excluded.action, at = excluded.at",
        )
        .bind(domain)
        .bind(if block { "block" } else { "allow" })
        .bind(crate::history::now())
        .execute(&self.pool)
        .await?;
        self.bump_federation().await
    }

    /// Takes `domain` off the command line's lists. With `only_block`,
    /// only if it is blocked there. False if it was not listed.
    pub async fn clear_federation_policy(
        &self,
        domain: &str,
        only_block: bool,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "DELETE FROM federation_policy WHERE domain = ?1 AND (?2 = 0 OR action = 'block')",
        )
        .bind(domain)
        .bind(only_block)
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0;
        self.bump_federation().await?;
        Ok(done)
    }

    // --- peers ------------------------------------------------------------

    /// Every server this one has talked to, by domain.
    pub async fn federation_peers(&self) -> anyhow::Result<Vec<StoredPeer>> {
        let rows = sqlx::query(
            "SELECT domain, first_seen, last_seen, info, fetched_at, hour,
                    requests_in, requests_out, refused
             FROM federation_peers ORDER BY domain",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(stored_peer).collect())
    }

    /// One server this one has talked to.
    pub async fn federation_peer(&self, domain: &str) -> anyhow::Result<Option<StoredPeer>> {
        let row = sqlx::query(
            "SELECT domain, first_seen, last_seen, info, fetched_at, hour,
                    requests_in, requests_out, refused
             FROM federation_peers WHERE domain = ?1",
        )
        .bind(domain)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(stored_peer))
    }

    /// Keeps `domain`'s federation object as fetched at `now`, and notes
    /// that it was seen.
    pub async fn save_federation_peer(
        &self,
        domain: &str,
        info: &str,
        now: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO federation_peers (domain, first_seen, last_seen, info, fetched_at)
             VALUES (?1, ?3, ?3, ?2, ?3)
             ON CONFLICT(domain) DO UPDATE SET info = ?2, fetched_at = ?3, last_seen = ?3",
        )
        .bind(domain)
        .bind(info)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Adds `traffic` with `domain` to its counts for Unix hour `hour`,
    /// starting them over if they were for an earlier hour, and notes
    /// that it was seen at `now`.
    pub async fn federation_count(
        &self,
        domain: &str,
        hour: i64,
        traffic: Traffic,
        now: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO federation_peers
                 (domain, first_seen, last_seen, hour, requests_in, requests_out, refused)
             VALUES (?1, ?6, ?6, ?2, ?3, ?4, ?5)
             ON CONFLICT(domain) DO UPDATE SET
                 last_seen = ?6,
                 requests_in = CASE WHEN hour = ?2 THEN requests_in ELSE 0 END + ?3,
                 requests_out = CASE WHEN hour = ?2 THEN requests_out ELSE 0 END + ?4,
                 refused = CASE WHEN hour = ?2 THEN refused ELSE 0 END + ?5,
                 hour = ?2",
        )
        .bind(domain)
        .bind(hour)
        .bind(traffic.requests_in)
        .bind(traffic.requests_out)
        .bind(traffic.refused)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Forgets `domain`: what was fetched from it and counted of it.
    /// False if nothing was kept.
    pub async fn forget_federation_peer(&self, domain: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM federation_peers WHERE domain = ?1")
            .bind(domain)
            .execute(&self.pool)
            .await?
            .rows_affected()
            > 0;
        self.bump_federation().await?;
        Ok(done)
    }

    /// The domains seen since `since` (Unix time).
    pub async fn federation_peers_since(&self, since: i64) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT domain FROM federation_peers WHERE last_seen >= ?1")
                .bind(since)
                .fetch_all(&self.pool)
                .await?,
        )
    }
}

fn stored_peer(r: sqlx::sqlite::SqliteRow) -> StoredPeer {
    StoredPeer {
        domain: r.get("domain"),
        first_seen: r.get("first_seen"),
        last_seen: r.get("last_seen"),
        info: r.get("info"),
        fetched_at: r.get("fetched_at"),
        hour: r.get("hour"),
        requests_in: r.get("requests_in"),
        requests_out: r.get("requests_out"),
        refused: r.get("refused"),
    }
}
