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
    pub generation: u64,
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
                serde_json::from_str::<hermod_proto::federation::FederationInfo>(info).ok()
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
        Self::stored_keys(&mut *self.pool.acquire().await?).await
    }

    pub(super) async fn stored_keys(
        conn: &mut sqlx::SqliteConnection,
    ) -> anyhow::Result<Vec<StoredKey>> {
        let rows = sqlx::query(
            "SELECT f.id, f.secret, f.public, f.created_at, f.expires_at, f.retired_at, f.revoked_at, g.generation
             FROM federation_keys f JOIN signing_generations g ON f.id=g.key_id
             ORDER BY f.created_at DESC, f.rowid DESC",
        )
        .fetch_all(conn)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| StoredKey {
                generation: r.get::<i64, _>("generation") as u64,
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
    pub async fn add_federation_key(&self, key: &mut StoredKey) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO federation_keys (id, secret, public, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&key.id)
        .bind(&key.secret)
        .bind(&key.public)
        .bind(key.created_at)
        .bind(key.expires_at)
        .execute(&mut *tx)
        .await?;
        let generation: i64 =
            sqlx::query_scalar("SELECT generation FROM signing_generations WHERE key_id=?")
                .bind(&key.id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        key.generation = generation.try_into()?;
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

    /// Consume a request only if its revocation was visible at the
    /// start of the successful discovery reload. A newer one waits.
    pub(crate) async fn take_federation_announce(&self, published: u64) -> anyhow::Result<bool> {
        if self.setting(ANNOUNCE).await?.is_none() {
            return Ok(false);
        }
        Ok(sqlx::query(
            "DELETE FROM settings WHERE key = ?1 AND
             (SELECT value FROM settings WHERE key = ?2) = ?3",
        )
        .bind(ANNOUNCE)
        .bind(GENERATION)
        .bind(published.to_string())
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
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

    pub(super) async fn bump_federation(&self) -> anyhow::Result<()> {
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
            "INSERT INTO federation_policy (domain, action) VALUES (?1, ?2)
             ON CONFLICT(domain) DO UPDATE SET action = excluded.action",
        )
        .bind(domain)
        .bind(if block { "block" } else { "allow" })
        .execute(&self.pool)
        .await?;
        self.bump_federation().await
    }

    /// Allows `domain`, as pairing does, unless the command line blocks
    /// it: pairing lifts no block, not even one set a moment ago that
    /// the running server has not read yet. False if it is blocked.
    pub async fn allow_unless_blocked(&self, domain: &str) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "INSERT INTO federation_policy (domain, action) VALUES (?1, 'allow')
             ON CONFLICT(domain) DO UPDATE SET action = excluded.action
              WHERE federation_policy.action <> 'block'",
        )
        .bind(domain)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        self.bump_federation().await?;
        Ok(true)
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

    /// The accounts on other servers the operator cut off, as addresses
    /// are compared.
    pub async fn federation_blocked_accounts(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT address FROM federation_blocked_accounts ORDER BY address")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Cuts the account at `address` (as addresses are compared) off
    /// from this server, or lets it back. False if nothing changed.
    pub async fn set_federation_account_blocked(
        &self,
        address: &str,
        blocked: bool,
    ) -> anyhow::Result<bool> {
        let done = if blocked {
            sqlx::query("INSERT OR IGNORE INTO federation_blocked_accounts (address) VALUES (?)")
                .bind(address)
        } else {
            sqlx::query("DELETE FROM federation_blocked_accounts WHERE address = ?").bind(address)
        }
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

/// What is remembered of an account on another server
/// ([`Db::remote_account`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRemote {
    /// The newest answer that had an account, as JSON.
    pub entry: Option<String>,
    /// The identity key that answer carried.
    pub identity_key: Option<Vec<u8>>,
    /// The version of the device list that key signed in it.
    pub list_version: u64,
    /// Whether the last answer had an account.
    pub present: bool,
    /// When the other server last answered.
    pub fetched_at: i64,
    /// When someone here last asked, as last written down.
    pub asked_at: i64,
}

/// What a new answer about an account on another server changes
/// ([`Db::save_remote_account`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAnswer<'a> {
    /// No such account.
    Gone,
    /// An account, but nothing newer than what is kept.
    Same,
    /// A newer answer to keep: its JSON, identity key and device list
    /// version.
    Newer {
        entry: &'a str,
        identity_key: &'a [u8],
        list_version: u64,
    },
}

impl Db {
    // --- each account's block list ------------------------------------------

    /// The people and the servers account `user_id` takes no notes from,
    /// each in order.
    pub async fn blocked(&self, user_id: i64) -> anyhow::Result<(Vec<String>, Vec<String>)> {
        let rows =
            sqlx::query("SELECT kind, value FROM account_blocks WHERE user_id = ?1 ORDER BY value")
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?;
        let (mut people, mut domains) = (Vec::new(), Vec::new());
        for row in rows {
            match row.get::<String, _>("kind").as_str() {
                "person" => people.push(row.get("value")),
                _ => domains.push(row.get("value")),
            }
        }
        Ok((people, domains))
    }

    /// Blocks a person (`address`, as addresses are compared) or a server
    /// for account `user_id`, or takes the block away. False if the
    /// account blocks as many as it may already.
    pub async fn set_blocked(
        &self,
        user_id: i64,
        person: bool,
        value: &str,
        blocked: bool,
    ) -> anyhow::Result<bool> {
        let kind = if person { "person" } else { "domain" };
        if !blocked {
            sqlx::query(
                "DELETE FROM account_blocks WHERE user_id = ?1 AND kind = ?2 AND value = ?3",
            )
            .bind(user_id)
            .bind(kind)
            .bind(value)
            .execute(&self.pool)
            .await?;
            return Ok(true);
        }
        // Counting and adding in one statement, so the cap holds.
        let done = sqlx::query(
            "INSERT INTO account_blocks (user_id, kind, value) SELECT ?1, ?2, ?3
             WHERE (SELECT COUNT(*) FROM account_blocks WHERE user_id = ?1) < ?4
                OR EXISTS (SELECT 1 FROM account_blocks
                           WHERE user_id = ?1 AND kind = ?2 AND value = ?3)
             ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(kind)
        .bind(value)
        .bind(hermod_proto::MAX_BLOCKED as i64)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() > 0 {
            return Ok(true);
        }
        // Nothing added: it was there already, or the list is full.
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM account_blocks
                            WHERE user_id = ?1 AND kind = ?2 AND value = ?3)",
        )
        .bind(user_id)
        .bind(kind)
        .bind(value)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Whether account `user_id` takes no notes from `address` (as
    /// addresses are compared), itself or its whole server.
    pub async fn blocks(&self, user_id: i64, address: &str) -> anyhow::Result<bool> {
        let domain = hermod_proto::split_address(address).1.unwrap_or_default();
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM account_blocks WHERE user_id = ?1
                 AND ((kind = 'person' AND value = ?2) OR (kind = 'domain' AND value = ?3)))",
        )
        .bind(user_id)
        .bind(address)
        .bind(domain)
        .fetch_one(&self.pool)
        .await?)
    }

    // --- accounts on other servers ------------------------------------------

    /// What is remembered of the account `address` on another server.
    pub async fn remote_account(&self, address: &str) -> anyhow::Result<Option<StoredRemote>> {
        Ok(sqlx::query(
            "SELECT entry, identity_key, list_version, present, fetched_at, asked_at
             FROM federation_directory WHERE address = ?1",
        )
        .bind(address)
        .fetch_optional(&self.pool)
        .await?
        .map(|r| StoredRemote {
            entry: r.get("entry"),
            identity_key: r.get("identity_key"),
            list_version: u64::try_from(r.get::<i64, _>("list_version")).unwrap_or(0),
            present: r.get("present"),
            fetched_at: r.get("fetched_at"),
            asked_at: r.get("asked_at"),
        }))
    }

    /// Someone here asked about `address` again.
    pub async fn asked_remote_account(&self, address: &str, now: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE federation_directory SET asked_at = ?2 WHERE address = ?1")
            .bind(address)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Keeps what `domain` answered about its account `address` just now.
    pub async fn save_remote_account(
        &self,
        address: &str,
        domain: &str,
        answer: RemoteAnswer<'_>,
        now: i64,
    ) -> anyhow::Result<()> {
        let (entry, key, version) = match answer {
            RemoteAnswer::Newer {
                entry,
                identity_key,
                list_version,
            } => (
                Some(entry),
                Some(identity_key),
                // SQLite's integers are signed: a version past that is as
                // high as one gets.
                Some(i64::try_from(list_version).unwrap_or(i64::MAX)),
            ),
            RemoteAnswer::Gone | RemoteAnswer::Same => (None, None, None),
        };
        sqlx::query(
            "INSERT INTO federation_directory
                 (address, domain, entry, identity_key, list_version, present, fetched_at, asked_at)
             VALUES (?1, ?2, ?3, ?4, COALESCE(?5, 0), ?6, ?7, ?7)
             ON CONFLICT(address) DO UPDATE SET
                 entry = COALESCE(?3, entry),
                 identity_key = COALESCE(?4, identity_key),
                 list_version = COALESCE(?5, list_version),
                 present = ?6,
                 fetched_at = ?7,
                 asked_at = ?7",
        )
        .bind(address)
        .bind(domain)
        .bind(entry)
        .bind(key)
        .bind(version)
        .bind(answer != RemoteAnswer::Gone)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Makes every answer kept from other servers `seconds` older, for
    /// tests of what happens once they are no longer fresh.
    #[cfg(test)]
    pub(crate) async fn age_remote_accounts(&self, seconds: i64) {
        sqlx::query("UPDATE federation_directory SET fetched_at = fetched_at - ?1")
            .bind(seconds)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Forgets the accounts on other servers nobody here asked about since
    /// `before`.
    pub async fn tidy_remote_accounts(&self, before: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM federation_directory WHERE asked_at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The other servers something is kept from: accounts looked up on
    /// them, and notes they left that wait in inboxes.
    pub async fn remote_domains(&self) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT domain FROM federation_directory
             UNION SELECT origin FROM inbox WHERE origin IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Drops what is kept from `domain`: the accounts looked up on it and
    /// the notes it left that still wait in inboxes. Gives how many notes
    /// went.
    pub async fn drop_remote_domain(&self, domain: &str) -> anyhow::Result<u64> {
        sqlx::query("DELETE FROM federation_directory WHERE domain = ?1")
            .bind(domain)
            .execute(&self.pool)
            .await?;
        Ok(sqlx::query("DELETE FROM inbox WHERE origin = ?1")
            .bind(domain)
            .execute(&self.pool)
            .await?
            .rows_affected())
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
