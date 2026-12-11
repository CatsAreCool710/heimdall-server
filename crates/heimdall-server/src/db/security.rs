//! What keeps logins safe, beyond the password: the server's OPAQUE key,
//! each account's OPAQUE record, authenticator apps (TOTP), backup codes,
//! passkeys, and logins approved with a short code (OAuth device
//! authorization, and browsers approved from an app).

use heimdall_opaque::ServerKey;
use heimdall_proto::{PasskeyInfo, SecurityStatus};
use sqlx::Row;

use super::{Account, Db, account_from, token_hash};

/// Authenticator steps (30 s each) a taken step may be ahead of a new
/// code's, with the step of skew codes are allowed, before it counts as
/// taken while the clock was wrong. A code is only good within a step of
/// its own, so one already used never passes again.
const TOTP_STEPS_AHEAD: i64 = 2;

/// The `settings` key the server's OPAQUE key is kept under.
const OPAQUE_KEY_SETTING: &str = "opaque_server_key";

/// What a password login needs to know about the account it names.
#[derive(Debug, Clone)]
pub struct LoginRecord {
    pub account: Account,
    /// The OPAQUE registration record; `None` until a password is set
    /// (accounts from before OPAQUE, until `heimdall-server user passwd`).
    pub record: Option<Vec<u8>>,
    /// Still waiting for an admin to approve it.
    pub pending: bool,
}

/// An account's authenticator app.
#[derive(Clone)]
pub struct TotpSecret {
    pub secret: Vec<u8>,
    /// Turned on (confirmed with a code); otherwise only set up.
    pub enabled: bool,
    /// The last time step a code was taken for.
    pub last_step: i64,
}

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpSecret")
            .field("enabled", &self.enabled)
            .field("last_step", &self.last_step)
            .finish_non_exhaustive()
    }
}

/// A passkey as stored: webauthn-rs's JSON for it, which the web pages
/// read.
#[derive(Debug, Clone)]
pub struct StoredPasskey {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub data: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// Which way round a login approved with a short code goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    /// An app waits, and the person approves it on the web pages (OAuth
    /// device authorization, RFC 8628).
    App,
    /// A browser waits, and the person approves it from an app.
    Browser,
}

impl GrantKind {
    fn as_str(self) -> &'static str {
        match self {
            GrantKind::App => "app",
            GrantKind::Browser => "browser",
        }
    }
}

/// A login waiting for approval, as the approving side sees it.
#[derive(Debug, Clone)]
pub struct Grant {
    pub id: i64,
    pub kind: GrantKind,
    /// The app asking, for [`GrantKind::App`].
    pub client_id: Option<String>,
    pub scopes: String,
    pub expires_at: i64,
}

/// What the waiting side hears when it asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantState {
    /// Nobody has answered yet.
    Waiting,
    /// Asked again sooner than it was told to.
    SlowDown,
    /// Approved by this account: the grant is used up by this answer.
    Approved {
        user_id: i64,
        client_id: Option<String>,
        scopes: String,
    },
    Denied,
    /// Expired, used up, or never there.
    Gone,
}

/// How many backup codes are made at once.
pub const BACKUP_CODES: usize = 10;

/// The letters short codes are made of (RFC 8628, 6.1): no vowels, so no
/// words, and none that look alike.
const CODE_LETTERS: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

/// A short code someone types: 8 of [`CODE_LETTERS`], shown as two groups
/// of four (`BCDF-GHJK`). About 34 bits: enough with the rate limits and a
/// short life.
pub fn new_user_code() -> String {
    let mut code = String::with_capacity(9);
    for i in 0..8 {
        if i == 4 {
            code.push('-');
        }
        code.push(CODE_LETTERS[random_below(CODE_LETTERS.len())] as char);
    }
    code
}

/// A short code as typed, made comparable: upper case, without spaces or
/// dashes, and shown again with its dash. `None` if it cannot be one.
pub fn normalize_user_code(typed: &str) -> Option<String> {
    let letters: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (letters.len() == 8 && letters.bytes().all(|b| CODE_LETTERS.contains(&b)))
        .then(|| format!("{}-{}", &letters[..4], &letters[4..]))
}

/// A backup code: 10 letters and digits from an alphabet without look-alikes,
/// shown as `xxxxx-xxxxx`. About 50 bits each.
fn new_backup_code() -> String {
    const LETTERS: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut code = String::with_capacity(11);
    for i in 0..10 {
        if i == 5 {
            code.push('-');
        }
        code.push(LETTERS[random_below(LETTERS.len())] as char);
    }
    code
}

/// A backup code as typed, as it is hashed: lower case, without spaces or
/// dashes.
fn normalize_backup_code(typed: &str) -> String {
    typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// A uniform random number below `n` (small `n`), by rejection.
fn random_below(n: usize) -> usize {
    let limit = 256 - 256 % n;
    loop {
        let mut b = [0u8; 1];
        getrandom::fill(&mut b).expect("the system random number generator works");
        if (b[0] as usize) < limit {
            return b[0] as usize % n;
        }
    }
}

fn passkey_from(r: &sqlx::sqlite::SqliteRow) -> StoredPasskey {
    StoredPasskey {
        id: r.get("id"),
        user_id: r.get("user_id"),
        name: r.get("name"),
        data: r.get("data"),
        created_at: r.get("created_at"),
        last_used_at: r.get("last_used_at"),
    }
}

impl Db {
    /// The server's OPAQUE key, made the first time it is asked for and
    /// kept in the database with the server's other secrets. Back the
    /// database up: without this key no password works.
    pub async fn opaque_key(&self) -> anyhow::Result<ServerKey> {
        if let Some(key) = self.stored_opaque_key().await? {
            return Ok(key);
        }
        use base64::Engine;
        // Two servers starting at once must end up with the same key: the
        // first one written wins, and both read it back.
        let fresh =
            base64::engine::general_purpose::STANDARD.encode(ServerKey::generate().to_bytes());
        sqlx::query("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)")
            .bind(OPAQUE_KEY_SETTING)
            .bind(fresh)
            .execute(&self.pool)
            .await?;
        self.stored_opaque_key()
            .await?
            .ok_or_else(|| anyhow::anyhow!("the OPAQUE key was not saved"))
    }

    /// The server's OPAQUE key as stored, if there is one.
    async fn stored_opaque_key(&self) -> anyhow::Result<Option<ServerKey>> {
        use base64::Engine;
        let Some(stored) = self.setting(OPAQUE_KEY_SETTING).await? else {
            return Ok(None);
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(stored.trim())
            .map_err(|e| anyhow::anyhow!("the stored OPAQUE key is not valid base64: {e}"))?;
        ServerKey::from_bytes(&bytes)
            .map(Some)
            .map_err(|_| anyhow::anyhow!("the stored OPAQUE key is damaged"))
    }

    /// The fingerprint of the server's OPAQUE key, if it has one yet,
    /// without making one (it works on a read-only database).
    pub async fn opaque_key_fingerprint(&self) -> anyhow::Result<Option<String>> {
        Ok(self.stored_opaque_key().await?.map(|k| k.fingerprint()))
    }

    /// What a password login for `username` needs: the account and its
    /// OPAQUE record, or `None` for no such account.
    pub async fn login_record(&self, username: &str) -> anyhow::Result<Option<LoginRecord>> {
        let row = sqlx::query(
            "SELECT id, username, disabled, admin, owner, auth_generation, pending, opaque_record
               FROM users WHERE name_key = ?",
        )
        .bind(heimdall_proto::user_key(username))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| LoginRecord {
            account: account_from(&r),
            record: r.get("opaque_record"),
            pending: r.get::<i64, _>("pending") != 0,
        }))
    }

    /// Notes that an account logged in.
    pub async fn record_login(&self, user_id: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET last_login_at = unixepoch() WHERE id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // --- second factors ---------------------------------------------------

    /// What an account has turned on.
    pub async fn security_status(&self, user_id: i64) -> anyhow::Result<SecurityStatus> {
        let totp: Option<i64> = sqlx::query_scalar("SELECT totp_enabled FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_codes WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?;
        let passkeys = self
            .passkeys(user_id)
            .await?
            .into_iter()
            .map(|p| PasskeyInfo {
                id: p.id,
                name: p.name,
                created_at: p.created_at,
                last_used_at: p.last_used_at,
            })
            .collect();
        Ok(SecurityStatus {
            totp: totp.unwrap_or(0) != 0,
            passkeys,
            backup_codes_left: left.max(0) as u32,
        })
    }

    /// The account's authenticator app, set up or on.
    pub async fn totp(&self, user_id: i64) -> anyhow::Result<Option<TotpSecret>> {
        let row = sqlx::query(
            "SELECT totp_secret, totp_enabled, totp_last_step FROM users WHERE id = ? AND totp_secret IS NOT NULL",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| TotpSecret {
            secret: r.get("totp_secret"),
            enabled: r.get::<i64, _>("totp_enabled") != 0,
            last_step: r.get("totp_last_step"),
        }))
    }

    /// Sets up a new authenticator app secret, not on yet. One already on
    /// stays on, with its old secret, until the new one is confirmed.
    pub async fn set_totp_pending(&self, user_id: i64, secret: &[u8]) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE id = ? AND totp_enabled = 0",
        )
        .bind(secret)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Turns the authenticator app on, from its first code's step.
    pub async fn enable_totp(&self, user_id: i64, step: i64) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ? AND totp_secret IS NOT NULL",
        )
        .bind(step)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Takes a code for time step `step`, unless one for it or a later
    /// step was taken already: false then, so no code works twice. A step
    /// taken far ahead of this one was taken while the clock was ahead,
    /// and is set right since: it does not lock the account out until the
    /// clock catches up. A code that was right then is no good now, as it
    /// is for another time.
    pub async fn take_totp_step(&self, user_id: i64, step: i64) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_enabled = 1
               AND (totp_last_step < ? OR totp_last_step > ? + ?)",
        )
        .bind(step)
        .bind(user_id)
        .bind(step)
        .bind(step)
        .bind(TOTP_STEPS_AHEAD)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Turns the authenticator app off and forgets its secret. Backup codes
    /// go too, unless a passkey is still there to need them.
    pub async fn disable_totp(&self, user_id: i64) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = 0 WHERE id = ?",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM backup_codes WHERE user_id = ?1 AND NOT EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?1)",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Turns every second factor off: the authenticator app, passkeys and
    /// backup codes. For `heimdall-server user second-factor-off`, when
    /// someone lost them. False if there is no such account.
    pub async fn clear_second_factors(&self, username: &str) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let id: Option<i64> = sqlx::query_scalar(
            "UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = 0
              WHERE name_key = ? AND pending = 0 RETURNING id",
        )
        .bind(heimdall_proto::user_key(username))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(id) = id else { return Ok(false) };
        for sql in [
            "DELETE FROM passkeys WHERE user_id = ?",
            "DELETE FROM backup_codes WHERE user_id = ?",
        ] {
            sqlx::query(sql).bind(id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// New backup codes, replacing any before: the codes, shown once.
    pub async fn new_backup_codes(&self, user_id: i64) -> anyhow::Result<Vec<String>> {
        let codes: Vec<String> = (0..BACKUP_CODES).map(|_| new_backup_code()).collect();
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM backup_codes WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        for code in &codes {
            sqlx::query("INSERT OR IGNORE INTO backup_codes (user_id, hash) VALUES (?, ?)")
                .bind(user_id)
                .bind(token_hash(&normalize_backup_code(code)))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(codes)
    }

    /// Uses up a backup code: true if it was one of the account's.
    pub async fn use_backup_code(&self, user_id: i64, typed: &str) -> anyhow::Result<bool> {
        let code = normalize_backup_code(typed);
        if code.len() != 10 {
            return Ok(false);
        }
        let done = sqlx::query("DELETE FROM backup_codes WHERE user_id = ? AND hash = ?")
            .bind(user_id)
            .bind(token_hash(&code))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Whether the account has backup codes left.
    pub async fn has_backup_codes(&self, user_id: i64) -> anyhow::Result<bool> {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM backup_codes WHERE user_id = ? LIMIT 1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(found.is_some())
    }

    // --- passkeys -----------------------------------------------------------

    /// The random id the account's passkeys know it by, made on first use.
    pub async fn webauthn_id(&self, user_id: i64) -> anyhow::Result<String> {
        let uuid = uuid::Uuid::new_v4().to_string();
        sqlx::query("UPDATE users SET webauthn_id = ? WHERE id = ? AND webauthn_id IS NULL")
            .bind(uuid)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(
            sqlx::query_scalar("SELECT webauthn_id FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// The account in use whose passkeys know it by `webauthn_id`.
    pub async fn account_by_webauthn_id(
        &self,
        webauthn_id: &str,
    ) -> anyhow::Result<Option<Account>> {
        let sql = format!(
            "SELECT {} FROM users WHERE webauthn_id = ? AND pending = 0",
            super::ACCOUNT_COLUMNS
        );
        let row = sqlx::query(&sql)
            .bind(webauthn_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(account_from))
    }

    /// An account's passkeys, oldest first.
    pub async fn passkeys(&self, user_id: i64) -> anyhow::Result<Vec<StoredPasskey>> {
        let rows = sqlx::query(
            "SELECT id, user_id, name, data, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(passkey_from).collect())
    }

    /// A passkey by its credential id.
    pub async fn passkey_by_cred(&self, cred_id: &[u8]) -> anyhow::Result<Option<StoredPasskey>> {
        let row = sqlx::query(
            "SELECT id, user_id, name, data, created_at, last_used_at FROM passkeys WHERE cred_id = ?",
        )
        .bind(cred_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(passkey_from))
    }

    /// Adds a passkey. False if one with that credential id is there.
    pub async fn add_passkey(
        &self,
        user_id: i64,
        name: &str,
        cred_id: &[u8],
        data: &str,
    ) -> anyhow::Result<bool> {
        let name: String = name.trim().chars().take(60).collect();
        let name = if name.is_empty() {
            "Passkey".to_string()
        } else {
            name
        };
        let done = sqlx::query(
            "INSERT OR IGNORE INTO passkeys (user_id, cred_id, name, data) VALUES (?, ?, ?, ?)",
        )
        .bind(user_id)
        .bind(cred_id)
        .bind(name)
        .bind(data)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Notes a passkey was used, with its data as updated (its counter).
    pub async fn passkey_used(&self, id: i64, data: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE passkeys SET data = ?, last_used_at = unixepoch() WHERE id = ?")
            .bind(data)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Removes one of an account's passkeys. Backup codes go with the last
    /// second factor. False if it was not one of the account's.
    pub async fn remove_passkey(&self, user_id: i64, id: i64) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query("DELETE FROM passkeys WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM backup_codes WHERE user_id = ?1
               AND NOT EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?1)
               AND NOT EXISTS (SELECT 1 FROM users WHERE id = ?1 AND totp_enabled = 1)",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(done.rows_affected() == 1)
    }

    // --- logins approved with a short code ---------------------------------

    /// Starts a login waiting for approval: the waiting side's secret and
    /// the short code to show. `client_id` is the app's, for
    /// [`GrantKind::App`].
    pub async fn create_grant(
        &self,
        kind: GrantKind,
        client_id: Option<&str>,
        scopes: &str,
        seconds: i64,
    ) -> anyhow::Result<(String, String)> {
        // Expired ones go only while the clock can be trusted
        // ([`crate::clock`]); kept, they are still refused.
        if crate::clock::may_delete_by_time() {
            sqlx::query("DELETE FROM device_grants WHERE expires_at <= unixepoch()")
                .execute(&self.pool)
                .await?;
        }
        let secret = super::new_secret();
        // A clash with a code in use is unlikely; try again if it happens.
        for _ in 0..5 {
            let code = new_user_code();
            let done = sqlx::query(
                "INSERT OR IGNORE INTO device_grants (kind, secret_hash, user_code, client_id, scopes, expires_at)
                 SELECT ?, ?, ?, (SELECT id FROM oauth_clients WHERE client_id = ?), ?, unixepoch() + ?",
            )
            .bind(kind.as_str())
            .bind(token_hash(&secret))
            .bind(&code)
            .bind(client_id)
            .bind(scopes)
            .bind(seconds)
            .execute(&self.pool)
            .await?;
            if done.rows_affected() == 1 {
                return Ok((secret, code));
            }
        }
        anyhow::bail!("could not find a free code")
    }

    /// A login of `kind` still waiting, by the short code typed.
    pub async fn grant_by_code(
        &self,
        kind: GrantKind,
        typed: &str,
    ) -> anyhow::Result<Option<Grant>> {
        let Some(code) = normalize_user_code(typed) else {
            return Ok(None);
        };
        let row = sqlx::query(
            "SELECT g.id, g.scopes, g.expires_at, c.client_id FROM device_grants g
               LEFT JOIN oauth_clients c ON c.id = g.client_id
              WHERE g.user_code = ? AND g.kind = ? AND g.status = 'waiting' AND g.expires_at > unixepoch()",
        )
        .bind(code)
        .bind(kind.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| Grant {
            id: r.get("id"),
            kind,
            client_id: r.get("client_id"),
            scopes: r.get("scopes"),
            expires_at: r.get("expires_at"),
        }))
    }

    /// Answers a waiting login: approved by account `user_id` (with
    /// `scopes`, for an app), or denied. False if it was no longer waiting.
    pub async fn decide_grant(
        &self,
        id: i64,
        user_id: i64,
        approve: bool,
        scopes: Option<&str>,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE device_grants SET status = ?, user_id = ?, scopes = coalesce(?, scopes)
              WHERE id = ? AND status = 'waiting' AND expires_at > unixepoch()",
        )
        .bind(if approve { "approved" } else { "denied" })
        .bind(user_id)
        .bind(scopes)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// What the waiting side, holding `secret`, hears. An approved or denied
    /// grant is used up by the answer. Asking again within `interval`
    /// seconds is answered [`GrantState::SlowDown`].
    pub async fn poll_grant(
        &self,
        kind: GrantKind,
        secret: &str,
        interval: i64,
    ) -> anyhow::Result<GrantState> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT g.id, g.status, g.user_id, g.scopes, g.polled_at, g.expires_at > unixepoch() AS live,
                    c.client_id, unixepoch() AS now
               FROM device_grants g LEFT JOIN oauth_clients c ON c.id = g.client_id
              WHERE g.secret_hash = ? AND g.kind = ?",
        )
        .bind(token_hash(secret))
        .bind(kind.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(GrantState::Gone);
        };
        let id: i64 = row.get("id");
        let status: String = row.get("status");
        let now: i64 = row.get("now");
        if row.get::<i64, _>("live") == 0 {
            sqlx::query("DELETE FROM device_grants WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(GrantState::Gone);
        }
        let state = match status.as_str() {
            "approved" => GrantState::Approved {
                user_id: row.get("user_id"),
                client_id: row.get("client_id"),
                scopes: row.get("scopes"),
            },
            "denied" => GrantState::Denied,
            _ if now - row.get::<i64, _>("polled_at") < interval => GrantState::SlowDown,
            _ => GrantState::Waiting,
        };
        if matches!(state, GrantState::Approved { .. } | GrantState::Denied) {
            sqlx::query("DELETE FROM device_grants WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query("UPDATE device_grants SET polled_at = ? WHERE id = ?")
                .bind(now)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::NewAccount;

    #[test]
    fn short_codes() {
        for _ in 0..50 {
            let code = new_user_code();
            assert_eq!(code.len(), 9);
            assert_eq!(normalize_user_code(&code).as_deref(), Some(code.as_str()));
            let typed = code.to_lowercase().replace('-', " ");
            assert_eq!(normalize_user_code(&typed), Some(code));
        }
        assert_eq!(
            normalize_user_code("ABCD-EFGH"),
            None,
            "vowels are not used"
        );
        assert_eq!(normalize_user_code("BCD"), None);
        let backup = new_backup_code();
        assert_eq!(backup.len(), 11);
        assert_eq!(normalize_backup_code(&backup.to_uppercase()).len(), 10);
    }

    #[tokio::test]
    async fn an_authenticator_code_works_once_even_after_the_clock_was_ahead() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "a password for kim").await.unwrap();
        db.set_totp_pending(kim.id, b"a secret").await.unwrap();
        db.enable_totp(kim.id, 1000).await.unwrap();
        // Once each, in order.
        assert!(db.take_totp_step(kim.id, 1001).await.unwrap());
        assert!(!db.take_totp_step(kim.id, 1001).await.unwrap());
        assert!(!db.take_totp_step(kim.id, 1000).await.unwrap());
        // Taken while the clock was a year ahead, then set right: now's
        // codes still work, once.
        let year = 365 * 2880;
        assert!(db.take_totp_step(kim.id, 1002 + year).await.unwrap());
        assert!(db.take_totp_step(kim.id, 1003).await.unwrap());
        assert!(!db.take_totp_step(kim.id, 1003).await.unwrap());
        // A step or two of skew is not a clock set right.
        assert!(!db.take_totp_step(kim.id, 1001).await.unwrap());
    }

    #[tokio::test]
    async fn the_opaque_key_is_made_once() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(db.opaque_key_fingerprint().await.unwrap(), None);
        let first = db.opaque_key().await.unwrap().fingerprint();
        assert_eq!(db.opaque_key().await.unwrap().fingerprint(), first);
        assert_eq!(db.opaque_key_fingerprint().await.unwrap(), Some(first));
    }

    #[tokio::test]
    async fn backup_codes_work_once() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db
            .create_account(
                "kim",
                "a long password",
                NewAccount::Active { admin: false },
            )
            .await
            .unwrap();
        let codes = db.new_backup_codes(kim.id).await.unwrap();
        assert_eq!(codes.len(), BACKUP_CODES);
        assert_eq!(
            db.security_status(kim.id).await.unwrap().backup_codes_left,
            10
        );
        // Typed loosely: upper case, no dash.
        let typed = codes[0].to_uppercase().replace('-', "");
        assert!(db.use_backup_code(kim.id, &typed).await.unwrap());
        assert!(
            !db.use_backup_code(kim.id, &codes[0]).await.unwrap(),
            "only once"
        );
        assert!(!db.use_backup_code(kim.id, "nonsense").await.unwrap());
        assert_eq!(
            db.security_status(kim.id).await.unwrap().backup_codes_left,
            9
        );
        // New ones replace the old.
        let fresh = db.new_backup_codes(kim.id).await.unwrap();
        assert!(!db.use_backup_code(kim.id, &codes[1]).await.unwrap());
        assert!(db.use_backup_code(kim.id, &fresh[1]).await.unwrap());
    }

    #[tokio::test]
    async fn grants_are_answered_once() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("kim", "a long password").await.unwrap();
        let (secret, code) = db
            .create_grant(GrantKind::Browser, None, "", 600)
            .await
            .unwrap();
        assert_eq!(
            db.poll_grant(GrantKind::Browser, &secret, 0).await.unwrap(),
            GrantState::Waiting
        );
        // Asked again at once, with an interval: too soon.
        assert_eq!(
            db.poll_grant(GrantKind::Browser, &secret, 5).await.unwrap(),
            GrantState::SlowDown
        );
        // The wrong kind, or the wrong secret, finds nothing.
        assert!(
            db.grant_by_code(GrantKind::App, &code)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            db.poll_grant(GrantKind::Browser, "other", 0).await.unwrap(),
            GrantState::Gone
        );
        let grant = db
            .grant_by_code(GrantKind::Browser, &code.to_lowercase())
            .await
            .unwrap()
            .unwrap();
        assert!(db.decide_grant(grant.id, kim.id, true, None).await.unwrap());
        assert!(
            !db.decide_grant(grant.id, kim.id, false, None)
                .await
                .unwrap()
        );
        assert!(matches!(
            db.poll_grant(GrantKind::Browser, &secret, 0).await.unwrap(),
            GrantState::Approved { user_id, .. } if user_id == kim.id
        ));
        assert_eq!(
            db.poll_grant(GrantKind::Browser, &secret, 0).await.unwrap(),
            GrantState::Gone,
            "used up"
        );
        // Expired ones are gone.
        let (secret, code) = db
            .create_grant(GrantKind::Browser, None, "", -1)
            .await
            .unwrap();
        assert!(
            db.grant_by_code(GrantKind::Browser, &code)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            db.poll_grant(GrantKind::Browser, &secret, 0).await.unwrap(),
            GrantState::Gone
        );
    }
}
