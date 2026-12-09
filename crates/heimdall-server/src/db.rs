//! User accounts, stored in SQLite.
//!
//! Passwords are hashed with Argon2id. Hashing is slow on purpose, so it
//! always runs on a blocking thread, never on the async workers.

use std::path::Path;
use std::str::FromStr;

use anyhow::Context;
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use heimdall_proto::moderation::ChannelState;
use heimdall_proto::{DeviceCert, IdentityInfo, InboxItem};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};

pub const MIN_PASSWORD_CHARS: usize = 8;
pub const MAX_PASSWORD_CHARS: usize = 256;

/// The schema. Nothing has been deployed yet, so it is kept as one piece;
/// once it has, changes go in as further entries, applied in order, and the
/// database's `user_version` says how many have run. Only ever append.
const MIGRATIONS: &[&str] = &[r#"
    CREATE TABLE users (
        id            INTEGER PRIMARY KEY,
        username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
        last_login_at INTEGER,
        disabled      INTEGER NOT NULL DEFAULT 0,
        admin         INTEGER NOT NULL DEFAULT 0,
        pending       INTEGER NOT NULL DEFAULT 0,
        signup_note   TEXT NOT NULL DEFAULT '',
        -- The account's published keys (JSON), set by its first device.
        identity      TEXT
    );
    -- The public channel directory: names only. No owners, no members.
    CREATE TABLE channels (
        id         INTEGER PRIMARY KEY,
        name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        -- The channel's moderation: its admin key, the signature handing
        -- over to it, and its signed rules (moderation::ChannelState).
        state      TEXT
    );
    CREATE TABLE settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE tokens (
        id           INTEGER PRIMARY KEY,
        hash         BLOB NOT NULL UNIQUE,
        user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        kind         TEXT NOT NULL,
        label        TEXT NOT NULL DEFAULT '',
        csrf         TEXT NOT NULL DEFAULT '',
        created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
        expires_at   INTEGER NOT NULL,
        last_used_at INTEGER
    );
    CREATE INDEX tokens_by_user ON tokens(user_id);
    CREATE TABLE push_subscriptions (
        token_id   INTEGER PRIMARY KEY REFERENCES tokens(id) ON DELETE CASCADE,
        endpoint   TEXT NOT NULL,
        p256dh     BLOB NOT NULL,
        auth       BLOB NOT NULL,
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
    );
    -- Each app install: its id, the device token keeping it logged in,
    -- and its certificate, signed by the account's identity key (published
    -- in users.identity).
    CREATE TABLE devices (
        id        TEXT PRIMARY KEY,
        user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_id  INTEGER REFERENCES tokens(id) ON DELETE CASCADE,
        cert      TEXT,
        last_seen INTEGER NOT NULL DEFAULT (unixepoch())
    );
    CREATE INDEX devices_by_user ON devices(user_id);
    -- Each account's vault, sealed with a key only its devices have.
    CREATE TABLE vaults (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        version INTEGER NOT NULL,
        data    BLOB NOT NULL
    );
    -- The account secret sealed with the user's recovery key.
    CREATE TABLE recovery (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        data    BLOB NOT NULL
    );
    -- Sealed notes left for an account. Who left them is not known.
    CREATE TABLE inbox (
        id         INTEGER PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        data       BLOB NOT NULL,
        created_at INTEGER NOT NULL DEFAULT (unixepoch())
    );
    CREATE INDEX inbox_by_user ON inbox(user_id);
    -- Conversations, by a random id. Their MLS group's epoch and latest
    -- GroupInfo, and the commits that got there, sealed with a key only
    -- their members have. Nothing says whose they are.
    CREATE TABLE rooms (
        id         TEXT PRIMARY KEY,
        auth_key   BLOB NOT NULL,
        epoch      INTEGER NOT NULL,
        group_info BLOB NOT NULL,
        -- Rooms of two contacts may be closed by either; channels' may not.
        closable   INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL DEFAULT (unixepoch())
    );
    CREATE TABLE room_commits (
        room_id    TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
        epoch      INTEGER NOT NULL,
        data       BLOB NOT NULL,
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        PRIMARY KEY (room_id, epoch)
    );
    -- Push endpoints of devices that want to hear about talk in a room.
    CREATE TABLE room_watches (
        room_id  TEXT NOT NULL,
        watch    TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        p256dh   BLOB NOT NULL,
        auth     BLOB NOT NULL,
        PRIMARY KEY (room_id, watch)
    );
    -- Passes already shown, by a hash of their input.
    CREATE TABLE spent_passes (
        day  INTEGER NOT NULL,
        hash BLOB NOT NULL,
        PRIMARY KEY (day, hash)
    );
    -- How many passes each account was given today, to limit them.
    CREATE TABLE pass_counts (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        day     INTEGER NOT NULL,
        issued  INTEGER NOT NULL,
        PRIMARY KEY (user_id, day)
    );
"#];

/// Where to push to one device, with its keys (RFC 8291).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTarget {
    pub to: PushTo,
    pub endpoint: String,
    pub p256dh: Vec<u8>,
    pub auth: Vec<u8>,
}

/// Whose subscription a push target is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PushTo {
    /// A logged-in device, by its device token: for its inbox.
    Device(i64),
    /// An anonymous watch on a room.
    Watch { room: String, watch: String },
}

/// Most notes an inbox holds before new ones are turned away.
pub const MAX_INBOX: usize = 200;

fn push_target_from(r: &sqlx::sqlite::SqliteRow) -> PushTarget {
    PushTarget {
        to: PushTo::Device(r.get("token_id")),
        endpoint: r.get("endpoint"),
        p256dh: r.get("p256dh"),
        auth: r.get("auth"),
    }
}

/// How long a web session lasts.
pub const WEB_SESSION_SECONDS: i64 = 12 * 60 * 60;
/// How long a one-time app link stays usable.
pub const LINK_SECONDS: i64 = 10 * 60;
/// How long a device stays logged in without being used.
pub const DEVICE_SECONDS: i64 = 365 * 24 * 60 * 60;

/// What a login token is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// A browser session on the web pages.
    Web,
    /// An app that stays logged in.
    Device,
    /// A one-time link or QR code from the account page.
    Link,
}

impl TokenKind {
    fn as_str(self) -> &'static str {
        match self {
            TokenKind::Web => "web",
            TokenKind::Device => "device",
            TokenKind::Link => "link",
        }
    }
}

/// A valid token and whose it is.
#[derive(Debug, Clone)]
pub struct TokenUse {
    pub token_id: i64,
    pub account: Account,
    /// For web sessions: the value forms must echo back.
    pub csrf: String,
}

/// A device that stays logged in, as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub id: i64,
    pub label: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// A new random secret: 256 bits, URL-safe text.
pub fn new_secret() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the system random number generator works");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Tokens are stored hashed, so a copy of the database cannot be used to
/// log in. They are random and long, so a fast hash is enough.
fn token_hash(token: &str) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(token.as_bytes()).to_vec()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: i64,
    /// Spelled as it was registered.
    pub username: String,
    pub disabled: bool,
    pub admin: bool,
}

/// The columns an `Account` is read from.
const ACCOUNT_COLUMNS: &str = "id, username, disabled, admin";

fn account_from(r: &sqlx::sqlite::SqliteRow) -> Account {
    Account {
        id: r.get("id"),
        username: r.get("username"),
        disabled: r.get::<i64, _>("disabled") != 0,
        admin: r.get::<i64, _>("admin") != 0,
    }
}

/// How a new account starts out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewAccount {
    /// Usable at once.
    Active { admin: bool },
    /// Waits for an admin to approve it. `note` is the person's message.
    Pending { note: String },
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("wrong username or password")]
    BadCredentials,
    #[error("this account is disabled")]
    Disabled,
    #[error("this account is waiting for an admin to approve it")]
    Pending,
    #[error("the username {0} is taken")]
    Taken(String),
    #[error("{0}")]
    Invalid(String),
    #[error("server error")]
    Internal(#[from] anyhow::Error),
}

#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
}

impl Db {
    /// Opens (creating if needed) the database file and brings the schema up
    /// to date.
    pub async fn open(path: &Path) -> anyhow::Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .with_context(|| format!("opening database {}", path.display()))?;
        let db = Db { pool };
        db.migrate().await?;
        Ok(db)
    }

    /// A private in-memory database, for tests.
    pub async fn open_in_memory() -> anyhow::Result<Self> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:")?;
        // In-memory databases are per connection, so keep exactly one.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        let db = Db { pool };
        db.migrate().await?;
        Ok(db)
    }

    async fn migrate(&self) -> anyhow::Result<()> {
        let mut conn = self.pool.acquire().await?;
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&mut *conn)
            .await?;
        let version = version as usize;
        if version > MIGRATIONS.len() {
            anyhow::bail!(
                "database schema version {version} is newer than this server understands ({}); \
                 upgrade the server",
                MIGRATIONS.len()
            );
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(version) {
            let mut tx = sqlx::Connection::begin(&mut *conn).await?;
            sqlx::raw_sql(sql)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("migration {}", i + 1))?;
            // A number we produce ourselves, so building the SQL is safe.
            sqlx::raw_sql(&format!("PRAGMA user_version = {}", i + 1))
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        Ok(())
    }

    /// Creates an ordinary, active account.
    pub async fn create_user(&self, username: &str, password: &str) -> Result<Account, AuthError> {
        self.create_account(username, password, NewAccount::Active { admin: false })
            .await
    }

    pub async fn create_account(
        &self,
        username: &str,
        password: &str,
        kind: NewAccount,
    ) -> Result<Account, AuthError> {
        let username = heimdall_proto::validate_name(username).map_err(AuthError::Invalid)?;
        if heimdall_proto::is_echo(&username) {
            return Err(AuthError::Invalid(format!(
                "the name {username} is reserved"
            )));
        }
        check_password(password)?;
        let hash = hash_password(password.to_string()).await?;
        let (admin, pending, note) = match kind {
            NewAccount::Active { admin } => (admin, false, String::new()),
            NewAccount::Pending { note } => (false, true, note.chars().take(500).collect()),
        };
        let result = sqlx::query("INSERT INTO users (username, password_hash, admin, pending, signup_note) VALUES (?, ?, ?, ?, ?)")
            .bind(&username)
            .bind(&hash)
            .bind(admin as i64)
            .bind(pending as i64)
            .bind(note)
            .execute(&self.pool)
            .await;
        match result {
            Ok(done) => Ok(Account {
                id: done.last_insert_rowid(),
                username,
                disabled: false,
                admin,
            }),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                Err(AuthError::Taken(username))
            }
            Err(e) => Err(AuthError::Internal(e.into())),
        }
    }

    /// Checks a username and password. On success, records the login time.
    pub async fn verify(&self, username: &str, password: &str) -> Result<Account, AuthError> {
        let row = sqlx::query("SELECT id, username, password_hash, disabled, admin, pending FROM users WHERE username = ?")
            .bind(username.trim())
            .fetch_optional(&self.pool)
            .await
            .map_err(anyhow::Error::from)?;
        let Some(row) = row else {
            // Spend the same time as a real check, so timing does not reveal
            // which usernames exist.
            let _ = verify_password(password.to_string(), dummy_hash().to_string()).await;
            return Err(AuthError::BadCredentials);
        };
        let hash: String = row.get("password_hash");
        if !verify_password(password.to_string(), hash).await? {
            return Err(AuthError::BadCredentials);
        }
        let account = account_from(&row);
        if row.get::<i64, _>("pending") != 0 {
            return Err(AuthError::Pending);
        }
        if account.disabled {
            return Err(AuthError::Disabled);
        }
        sqlx::query("UPDATE users SET last_login_at = unixepoch() WHERE id = ?")
            .bind(account.id)
            .execute(&self.pool)
            .await
            .map_err(anyhow::Error::from)?;
        Ok(account)
    }

    pub async fn set_password(&self, username: &str, password: &str) -> Result<(), AuthError> {
        check_password(password)?;
        let hash = hash_password(password.to_string()).await?;
        let done = sqlx::query("UPDATE users SET password_hash = ? WHERE username = ?")
            .bind(hash)
            .bind(username.trim())
            .execute(&self.pool)
            .await
            .map_err(anyhow::Error::from)?;
        if done.rows_affected() == 0 {
            return Err(AuthError::Invalid(format!("no user called {username}")));
        }
        Ok(())
    }

    pub async fn set_disabled(&self, username: &str, disabled: bool) -> anyhow::Result<bool> {
        let done = sqlx::query("UPDATE users SET disabled = ? WHERE username = ? AND pending = 0")
            .bind(disabled as i64)
            .bind(username.trim())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn delete_user(&self, username: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM users WHERE username = ?")
            .bind(username.trim())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// An active account by name. Sign-ups still waiting for approval are
    /// not accounts yet, so they are not found.
    pub async fn find_user(&self, username: &str) -> anyhow::Result<Option<Account>> {
        let sql = format!("SELECT {ACCOUNT_COLUMNS} FROM users WHERE username = ? AND pending = 0");
        let row = sqlx::query(&sql)
            .bind(username.trim())
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(account_from))
    }

    pub async fn account_by_id(&self, id: i64) -> anyhow::Result<Option<Account>> {
        let sql = format!("SELECT {ACCOUNT_COLUMNS} FROM users WHERE id = ? AND pending = 0");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(account_from))
    }

    pub async fn set_admin(&self, username: &str, admin: bool) -> anyhow::Result<bool> {
        let done = sqlx::query("UPDATE users SET admin = ? WHERE username = ? AND pending = 0")
            .bind(admin as i64)
            .bind(username.trim())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    // --- sign-ups -------------------------------------------------------

    pub async fn signup_mode(&self) -> anyhow::Result<heimdall_proto::SignupMode> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = 'signups'")
                .fetch_optional(&self.pool)
                .await?;
        Ok(value
            .as_deref()
            .and_then(heimdall_proto::SignupMode::parse)
            .unwrap_or_default())
    }

    pub async fn set_signup_mode(&self, mode: heimdall_proto::SignupMode) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES ('signups', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(mode.as_str())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn pending_signups(&self) -> anyhow::Result<Vec<heimdall_proto::PendingSignup>> {
        let rows = sqlx::query("SELECT username, signup_note, created_at FROM users WHERE pending = 1 ORDER BY created_at, username")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| heimdall_proto::PendingSignup {
                name: r.get("username"),
                note: r.get("signup_note"),
                requested_at: r.get("created_at"),
            })
            .collect())
    }

    /// Lets a waiting sign-up in. Returns false if there is no such request.
    pub async fn approve_signup(&self, username: &str) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET pending = 0, signup_note = '' WHERE username = ? AND pending = 1",
        )
        .bind(username.trim())
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Turns a waiting sign-up away, deleting it.
    pub async fn reject_signup(&self, username: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM users WHERE username = ? AND pending = 1")
            .bind(username.trim())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Active accounts, as admins see them: names and standing only.
    pub async fn account_list(&self) -> anyhow::Result<Vec<heimdall_proto::AccountInfo>> {
        Ok(self
            .list_users()
            .await?
            .into_iter()
            .map(|a| heimdall_proto::AccountInfo {
                name: a.username,
                admin: a.admin,
                disabled: a.disabled,
            })
            .collect())
    }

    // --- settings -------------------------------------------------------

    pub async fn setting(&self, key: &str) -> anyhow::Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
                .bind(key)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // --- push -----------------------------------------------------------

    /// Sets where a device gets push notifications, replacing any earlier
    /// subscription of that device.
    pub async fn set_push(
        &self,
        token_id: i64,
        endpoint: &str,
        p256dh: &[u8],
        auth: &[u8],
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO push_subscriptions (token_id, endpoint, p256dh, auth) VALUES (?, ?, ?, ?)
             ON CONFLICT(token_id) DO UPDATE SET endpoint = excluded.endpoint, p256dh = excluded.p256dh, auth = excluded.auth",
        )
        .bind(token_id)
        .bind(endpoint)
        .bind(p256dh)
        .bind(auth)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn remove_push(&self, token_id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM push_subscriptions WHERE token_id = ?")
            .bind(token_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Push subscriptions of one account's devices.
    pub async fn push_targets_for(&self, user_id: i64) -> anyhow::Result<Vec<PushTarget>> {
        let rows = sqlx::query(
            "SELECT p.token_id, p.endpoint, p.p256dh, p.auth FROM push_subscriptions p
               JOIN tokens t ON t.id = p.token_id JOIN users u ON u.id = t.user_id
              WHERE u.id = ? AND u.disabled = 0 AND t.expires_at > unixepoch()",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(push_target_from).collect())
    }

    // --- tokens ---------------------------------------------------------

    /// Makes a new login token for an account and returns it. Only its hash
    /// is kept.
    pub async fn issue_token(
        &self,
        user_id: i64,
        kind: TokenKind,
        label: &str,
    ) -> anyhow::Result<String> {
        let token = new_secret();
        let lifetime = match kind {
            TokenKind::Web => WEB_SESSION_SECONDS,
            TokenKind::Device => DEVICE_SECONDS,
            TokenKind::Link => LINK_SECONDS,
        };
        let csrf = if kind == TokenKind::Web {
            new_secret()
        } else {
            String::new()
        };
        let label: String = label.chars().take(100).collect();
        sqlx::query(
            "INSERT INTO tokens (hash, user_id, kind, label, csrf, expires_at) VALUES (?, ?, ?, ?, ?, unixepoch() + ?)",
        )
        .bind(token_hash(&token))
        .bind(user_id)
        .bind(kind.as_str())
        .bind(label)
        .bind(csrf)
        .bind(lifetime)
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    /// Checks a token. Expired tokens, and tokens of disabled accounts, do
    /// not count. A link token is used up by this; a device token's time
    /// is extended.
    pub async fn use_token(
        &self,
        token: &str,
        kind: TokenKind,
    ) -> anyhow::Result<Option<TokenUse>> {
        let sql = format!(
            "SELECT t.id AS token_id, t.csrf, u.{} FROM tokens t JOIN users u ON u.id = t.user_id
              WHERE t.hash = ? AND t.kind = ? AND t.expires_at > unixepoch() AND u.pending = 0 AND u.disabled = 0",
            ACCOUNT_COLUMNS.replace(", ", ", u.")
        );
        let row = sqlx::query(&sql)
            .bind(token_hash(token))
            .bind(kind.as_str())
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let found = TokenUse {
            token_id: row.get("token_id"),
            account: account_from(&row),
            csrf: row.get("csrf"),
        };
        match kind {
            TokenKind::Link => {
                // Single use: whoever deletes it first gets it.
                let done = sqlx::query("DELETE FROM tokens WHERE id = ?")
                    .bind(found.token_id)
                    .execute(&self.pool)
                    .await?;
                if done.rows_affected() == 0 {
                    return Ok(None);
                }
            }
            TokenKind::Device => {
                sqlx::query("UPDATE tokens SET last_used_at = unixepoch(), expires_at = unixepoch() + ? WHERE id = ?")
                    .bind(DEVICE_SECONDS)
                    .bind(found.token_id)
                    .execute(&self.pool)
                    .await?;
            }
            TokenKind::Web => {}
        }
        Ok(Some(found))
    }

    /// Revokes a token given the token itself.
    pub async fn revoke_token_value(&self, token: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM tokens WHERE hash = ?")
            .bind(token_hash(token))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn revoke_token(&self, token_id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM tokens WHERE id = ?")
            .bind(token_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Ends every session and device of an account.
    pub async fn revoke_all_tokens(&self, user_id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM tokens WHERE user_id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Logs out every device and browser of an account but the one with
    /// token `keep`.
    pub async fn revoke_tokens_except(
        &self,
        user_id: i64,
        keep: Option<i64>,
    ) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM tokens WHERE user_id = ? AND id IS NOT ?")
            .bind(user_id)
            .bind(keep)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// An account's logged-in devices, newest first.
    pub async fn devices(&self, user_id: i64) -> anyhow::Result<Vec<Device>> {
        let rows = sqlx::query(
            "SELECT id, label, created_at, last_used_at FROM tokens
              WHERE user_id = ? AND kind = 'device' AND expires_at > unixepoch() ORDER BY created_at DESC, id DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| Device {
                id: r.get("id"),
                label: r.get("label"),
                created_at: r.get("created_at"),
                last_used_at: r.get("last_used_at"),
            })
            .collect())
    }

    /// Logs one of an account's own devices out.
    pub async fn revoke_device(&self, user_id: i64, device_id: i64) -> anyhow::Result<bool> {
        let done =
            sqlx::query("DELETE FROM tokens WHERE id = ? AND user_id = ? AND kind = 'device'")
                .bind(device_id)
                .bind(user_id)
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Drops expired tokens.
    pub async fn sweep_tokens(&self) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM tokens WHERE expires_at <= unixepoch()")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // --- identities and devices -----------------------------------------

    /// An account's published keys, if its first device has set them.
    pub async fn identity(&self, user_id: i64) -> anyhow::Result<Option<IdentityInfo>> {
        let json: Option<String> = sqlx::query_scalar("SELECT identity FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
            .flatten();
        Ok(json.and_then(|j| serde_json::from_str(&j).ok()))
    }

    /// Publishes an account's keys. A new identity makes every device
    /// certificate signed with the old one worthless, so they all go.
    pub async fn set_identity(&self, user_id: i64, identity: &IdentityInfo) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET identity = ? WHERE id = ?")
            .bind(serde_json::to_string(identity)?)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE devices SET cert = NULL WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records that an app install with device id `id` logged in to
    /// `user_id`, with the device token it stays logged in with, if any.
    /// Returns false if the id belongs to another account.
    pub async fn register_device(
        &self,
        id: &str,
        user_id: i64,
        token_id: Option<i64>,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "INSERT INTO devices (id, user_id, token_id) VALUES (?, ?, ?)
             ON CONFLICT (id) DO UPDATE SET last_seen = unixepoch(),
                    token_id = COALESCE(excluded.token_id, devices.token_id)
              WHERE devices.user_id = excluded.user_id",
        )
        .bind(id)
        .bind(user_id)
        .bind(token_id)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Stores a device's certificate.
    pub async fn set_device_cert(
        &self,
        id: &str,
        user_id: i64,
        cert: &DeviceCert,
    ) -> anyhow::Result<()> {
        sqlx::query("UPDATE devices SET cert = ? WHERE id = ? AND user_id = ?")
            .bind(serde_json::to_string(cert)?)
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Forgets a device, for when it logs out for good.
    pub async fn forget_device(&self, id: &str, user_id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM devices WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The certificates of an account's devices.
    pub async fn device_certs(&self, user_id: i64) -> anyhow::Result<Vec<DeviceCert>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT cert FROM devices WHERE user_id = ? AND cert IS NOT NULL ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .filter_map(|j| serde_json::from_str(j).ok())
            .collect())
    }

    /// The directory: an account in use, by name, with its published keys
    /// and devices. `None` for no such account, or one disabled or waiting.
    pub async fn directory(
        &self,
        name: &str,
    ) -> anyhow::Result<Option<(String, IdentityInfo, Vec<DeviceCert>)>> {
        let row = sqlx::query("SELECT id, username, identity FROM users WHERE username = ? AND disabled = 0 AND pending = 0")
            .bind(name.trim())
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let Some(identity) = row
            .get::<Option<String>, _>("identity")
            .and_then(|j| serde_json::from_str(&j).ok())
        else {
            return Ok(None);
        };
        let devices = self.device_certs(row.get("id")).await?;
        Ok(Some((row.get("username"), identity, devices)))
    }

    // --- vault and inbox ------------------------------------------------

    /// An account's vault: its version (0 before the first save) and data.
    pub async fn recovery(&self, user_id: i64) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(
            sqlx::query_scalar("SELECT data FROM recovery WHERE user_id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    pub async fn set_recovery(&self, user_id: i64, data: &[u8]) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO recovery (user_id, data) VALUES (?, ?)
             ON CONFLICT (user_id) DO UPDATE SET data = excluded.data",
        )
        .bind(user_id)
        .bind(data)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn vault(&self, user_id: i64) -> anyhow::Result<(u64, Option<Vec<u8>>)> {
        let row = sqlx::query("SELECT version, data FROM vaults WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map_or((0, None), |r| {
            (r.get::<i64, _>("version") as u64, Some(r.get("data")))
        }))
    }

    /// Saves a vault made from version `base`. If another device saved
    /// since, nothing changes and the current vault comes back as the error.
    pub async fn put_vault(
        &self,
        user_id: i64,
        base: u64,
        data: &[u8],
    ) -> anyhow::Result<Result<u64, (u64, Option<Vec<u8>>)>> {
        let done = if base == 0 {
            sqlx::query("INSERT OR IGNORE INTO vaults (user_id, version, data) VALUES (?, 1, ?)")
                .bind(user_id)
                .bind(data)
                .execute(&self.pool)
                .await?
        } else {
            sqlx::query("UPDATE vaults SET version = version + 1, data = ? WHERE user_id = ? AND version = ?")
                .bind(data)
                .bind(user_id)
                .bind(base as i64)
                .execute(&self.pool)
                .await?
        };
        if done.rows_affected() == 1 {
            return Ok(Ok(base + 1));
        }
        Ok(Err(self.vault(user_id).await?))
    }

    /// Leaves a sealed note in an account's inbox. Returns the account's id
    /// and the item, or `None` if there is no such account in use or its
    /// inbox is full.
    pub async fn deliver(
        &self,
        name: &str,
        data: &[u8],
    ) -> anyhow::Result<Option<(i64, InboxItem)>> {
        let user: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM users WHERE username = ? AND disabled = 0 AND pending = 0",
        )
        .bind(name.trim())
        .fetch_optional(&self.pool)
        .await?;
        let Some(user_id) = user else { return Ok(None) };
        // Checking the count and adding in one statement, so the cap holds
        // even with deliveries racing.
        let done = sqlx::query(
            "INSERT INTO inbox (user_id, data) SELECT ?, ?              WHERE (SELECT COUNT(*) FROM inbox WHERE user_id = ?) < ?",
        )
        .bind(user_id)
        .bind(data)
        .bind(user_id)
        .bind(MAX_INBOX as i64)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(None);
        }
        let id = done.last_insert_rowid();
        Ok(Some((
            user_id,
            InboxItem {
                id,
                data: data.to_vec(),
            },
        )))
    }

    pub async fn inbox(&self, user_id: i64) -> anyhow::Result<Vec<InboxItem>> {
        let rows = sqlx::query("SELECT id, data FROM inbox WHERE user_id = ? ORDER BY id")
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| InboxItem {
                id: r.get("id"),
                data: r.get("data"),
            })
            .collect())
    }

    pub async fn ack_inbox(&self, user_id: i64, id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM inbox WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // --- channels -------------------------------------------------------

    /// A channel's name as stored, if it is in the directory.
    pub async fn find_channel(&self, name: &str) -> anyhow::Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT name FROM channels WHERE name = ?")
                .bind(name.trim())
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Puts a channel in the directory. `Ok(Some(name))` if it is new,
    /// `Ok(None)` if the name was taken, `Err` if it is no good.
    pub async fn create_channel(
        &self,
        name: &str,
        admin_key: Option<&[u8]>,
    ) -> anyhow::Result<Result<Option<String>, String>> {
        let name = match heimdall_proto::validate_name(name) {
            Ok(name) => name,
            Err(e) => return Ok(Err(format!("bad channel name: {e}"))),
        };
        let state = admin_key.map(|key| ChannelState {
            admin_key: Some(key.to_vec()),
            handovers: Vec::new(),
            policy: None,
        });
        let done = sqlx::query("INSERT OR IGNORE INTO channels (name, state) VALUES (?, ?)")
            .bind(&name)
            .bind(state.map(|s| serde_json::to_string(&s)).transpose()?)
            .execute(&self.pool)
            .await?;
        Ok(Ok((done.rows_affected() == 1).then_some(name)))
    }

    /// Every channel's name. Who is in them, the server does not know.
    pub async fn list_channels(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT name FROM channels ORDER BY name")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// The channel whose room is `room`, if any: its name and moderation.
    pub async fn channel_by_room(
        &self,
        room: &str,
        domain: &str,
    ) -> anyhow::Result<Option<(String, Option<ChannelState>)>> {
        let rows = sqlx::query("SELECT name, state FROM channels")
            .fetch_all(&self.pool)
            .await?;
        for row in rows {
            let name: String = row.get("name");
            if heimdall_proto::channel_room_id(&name, domain) == room {
                let state: Option<String> = row.get("state");
                let state = state.and_then(|s| serde_json::from_str(&s).ok());
                return Ok(Some((name, state)));
            }
        }
        Ok(None)
    }

    pub async fn set_channel_state(&self, name: &str, state: &ChannelState) -> anyhow::Result<()> {
        sqlx::query("UPDATE channels SET state = ? WHERE name = ?")
            .bind(serde_json::to_string(state)?)
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Takes a channel out of the directory.
    pub async fn delete_channel(&self, name: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM channels WHERE name = ?")
            .bind(name.trim())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    // --- rooms ----------------------------------------------------------

    /// A room's auth key, epoch and latest sealed GroupInfo.
    pub async fn room(&self, id: &str) -> anyhow::Result<Option<(Vec<u8>, u64, Vec<u8>)>> {
        let row = sqlx::query("SELECT auth_key, epoch, group_info FROM rooms WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| {
            (
                r.get("auth_key"),
                r.get::<i64, _>("epoch") as u64,
                r.get("group_info"),
            )
        }))
    }

    /// A room's sealed commits from `from` on, oldest first.
    pub async fn room_commits(&self, id: &str, from: u64) -> anyhow::Result<Vec<(u64, Vec<u8>)>> {
        let rows = sqlx::query(
            "SELECT epoch, data FROM room_commits WHERE room_id = ? AND epoch >= ? ORDER BY epoch",
        )
        .bind(id)
        .bind(from as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.get::<i64, _>("epoch") as u64, r.get("data")))
            .collect())
    }

    /// Starts a room at epoch 0, unless it exists.
    pub async fn create_room(
        &self,
        id: &str,
        auth_key: &[u8],
        group_info: &[u8],
        closable: bool,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query("INSERT OR IGNORE INTO rooms (id, auth_key, epoch, group_info, closable) VALUES (?, ?, 0, ?, ?)")
            .bind(id)
            .bind(auth_key)
            .bind(group_info)
            .bind(closable)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Accepts a commit made in `epoch` if the room is still in it, and
    /// returns the new epoch. Only the first commit for an epoch gets in.
    pub async fn commit_room(
        &self,
        id: &str,
        epoch: u64,
        commit: &[u8],
        group_info: &[u8],
    ) -> anyhow::Result<Option<u64>> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query(
            "UPDATE rooms SET epoch = epoch + 1, group_info = ?, updated_at = unixepoch() WHERE id = ? AND epoch = ?",
        )
        .bind(group_info)
        .bind(id)
        .bind(epoch as i64)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(None);
        }
        sqlx::query("INSERT INTO room_commits (room_id, epoch, data) VALUES (?, ?, ?)")
            .bind(id)
            .bind(epoch as i64)
            .bind(commit)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(epoch + 1))
    }

    /// Deletes a room that may be closed, with its commits and push
    /// watches. False if there is none, or it may not be closed.
    pub async fn delete_room(&self, id: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM rooms WHERE id = ? AND closable = 1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query("DELETE FROM room_watches WHERE room_id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Starts a room over: its group, commits and watches go, and the
    /// next member to come makes a new group. For a channel whose group
    /// was broken or taken over.
    pub async fn reset_room(&self, id: &str) -> anyhow::Result<bool> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query("DELETE FROM rooms WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM room_commits WHERE room_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM room_watches WHERE room_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(done.rows_affected() > 0)
    }

    /// How many rooms there are, for the admin overview.
    pub async fn room_count(&self) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM rooms")
            .fetch_one(&self.pool)
            .await?)
    }

    // --- passes ---------------------------------------------------------

    /// Marks a pass as used. False if it was used before.
    pub async fn spend_pass(&self, day: u64, input: &[u8]) -> anyhow::Result<bool> {
        use sha2::Digest;
        let done = sqlx::query("INSERT OR IGNORE INTO spent_passes (day, hash) VALUES (?, ?)")
            .bind(day as i64)
            .bind(sha2::Sha256::digest(input).to_vec())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Counts passes handed to an account today, and allows `asked` more if
    /// that stays within `limit`.
    pub async fn take_passes(
        &self,
        user_id: i64,
        day: u64,
        asked: usize,
        limit: usize,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "INSERT INTO pass_counts (user_id, day, issued) VALUES (?, ?, ?)
             ON CONFLICT (user_id, day) DO UPDATE SET issued = issued + excluded.issued
              WHERE pass_counts.issued + excluded.issued <= ?",
        )
        .bind(user_id)
        .bind(day as i64)
        .bind(asked as i64)
        .bind(limit as i64)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1 && asked <= limit)
    }

    // --- room push watches ----------------------------------------------

    pub async fn watch(
        &self,
        room: &str,
        watch: &str,
        endpoint: &str,
        p256dh: &[u8],
        auth: &[u8],
    ) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO room_watches (room_id, watch, endpoint, p256dh, auth) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (room_id, watch) DO UPDATE SET endpoint = excluded.endpoint, p256dh = excluded.p256dh, auth = excluded.auth",
        )
        .bind(room)
        .bind(watch)
        .bind(endpoint)
        .bind(p256dh)
        .bind(auth)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn unwatch(&self, room: &str, watch: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM room_watches WHERE room_id = ? AND watch = ?")
            .bind(room)
            .bind(watch)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Where to push about a room: (watch id, target).
    pub async fn watches(&self, room: &str) -> anyhow::Result<Vec<(String, PushTarget)>> {
        let rows =
            sqlx::query("SELECT watch, endpoint, p256dh, auth FROM room_watches WHERE room_id = ?")
                .bind(room)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let watch: String = r.get("watch");
                let target = PushTarget {
                    to: PushTo::Watch {
                        room: room.to_string(),
                        watch: watch.clone(),
                    },
                    endpoint: r.get("endpoint"),
                    p256dh: r.get("p256dh"),
                    auth: r.get("auth"),
                };
                (watch, target)
            })
            .collect())
    }

    /// Drops what has served its time: commits older than a month (devices
    /// that far behind join afresh), devices not seen for three months that
    /// no device token keeps, spent passes past their days, unread inbox
    /// items after a month, and pass counts of past days.
    pub async fn sweep(&self) -> anyhow::Result<()> {
        let today = heimdall_proto::passes::today() as i64;
        for (sql, bind) in [
            (
                "DELETE FROM room_commits WHERE created_at < unixepoch() - 30 * 86400",
                None,
            ),
            (
                "DELETE FROM devices WHERE token_id IS NULL AND last_seen < unixepoch() - 90 * 86400",
                None,
            ),
            (
                "DELETE FROM inbox WHERE created_at < unixepoch() - 30 * 86400",
                None,
            ),
            ("DELETE FROM spent_passes WHERE day < ?", Some(today - 2)),
            ("DELETE FROM pass_counts WHERE day < ?", Some(today)),
        ] {
            let mut query = sqlx::query(sql);
            if let Some(b) = bind {
                query = query.bind(b);
            }
            query.execute(&self.pool).await?;
        }
        Ok(())
    }

    /// Active accounts, without sign-ups still waiting for approval.
    pub async fn list_users(&self) -> anyhow::Result<Vec<Account>> {
        let sql =
            format!("SELECT {ACCOUNT_COLUMNS} FROM users WHERE pending = 0 ORDER BY username");
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(account_from).collect())
    }
}

fn check_password(password: &str) -> Result<(), AuthError> {
    let n = password.chars().count();
    if n < MIN_PASSWORD_CHARS {
        return Err(AuthError::Invalid(format!(
            "passwords need at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    if n > MAX_PASSWORD_CHARS {
        return Err(AuthError::Invalid(format!(
            "passwords can be at most {MAX_PASSWORD_CHARS} characters"
        )));
    }
    Ok(())
}

/// Argon2 takes about 19 MiB and a CPU core per check: only a few at once,
/// so a flood of logins queues instead of exhausting memory.
static HASHING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

async fn hash_password(password: String) -> anyhow::Result<String> {
    let _permit = HASHING.acquire().await?;
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| anyhow::anyhow!("hashing password: {e}"))
    })
    .await?
}

async fn verify_password(password: String, hash: String) -> anyhow::Result<bool> {
    let _permit = HASHING.acquire().await?;
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&hash)
            .map_err(|e| anyhow::anyhow!("stored hash is unreadable: {e}"))?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
    })
    .await?
}

/// A fixed hash with default parameters, used when the username is unknown.
fn dummy_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| {
        Argon2::default()
            .hash_password(b"not a real password")
            .unwrap()
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn create_and_verify() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user(" Kim ", "correct horse").await.unwrap();
        assert_eq!(kim.username, "Kim");

        // Usernames are case-insensitive; the stored spelling comes back.
        assert_eq!(db.verify("kim", "correct horse").await.unwrap(), kim);
        assert!(matches!(
            db.verify("Kim", "wrong horse").await,
            Err(AuthError::BadCredentials)
        ));
        assert!(matches!(
            db.verify("nobody", "correct horse").await,
            Err(AuthError::BadCredentials)
        ));
        assert!(matches!(
            db.create_user("KIM", "another one").await,
            Err(AuthError::Taken(_))
        ));
    }

    #[tokio::test]
    async fn rules() {
        let db = Db::open_in_memory().await.unwrap();
        assert!(matches!(
            db.create_user("Kim", "short").await,
            Err(AuthError::Invalid(_))
        ));
        assert!(matches!(
            db.create_user("echo", "long enough").await,
            Err(AuthError::Invalid(_))
        ));
        assert!(matches!(
            db.create_user("", "long enough").await,
            Err(AuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn manage() {
        let db = Db::open_in_memory().await.unwrap();
        db.create_user("Kim", "first password").await.unwrap();
        db.set_password("kim", "second password").await.unwrap();
        assert!(db.verify("Kim", "first password").await.is_err());
        db.verify("Kim", "second password").await.unwrap();

        assert!(db.set_disabled("Kim", true).await.unwrap());
        assert!(matches!(
            db.verify("Kim", "second password").await,
            Err(AuthError::Disabled)
        ));
        db.set_disabled("Kim", false).await.unwrap();

        db.create_user("Sam", "sam password").await.unwrap();
        let names: Vec<_> = db
            .list_users()
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.username)
            .collect();
        assert_eq!(names, ["Kim", "Sam"]);
        assert!(db.delete_user("kim").await.unwrap());
        assert!(!db.delete_user("kim").await.unwrap());
    }

    #[tokio::test]
    async fn channel_directory_names_nobody() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(
            db.create_channel(" Hiking ", None).await.unwrap(),
            Ok(Some("Hiking".into()))
        );
        assert_eq!(
            db.create_channel("hiking", None).await.unwrap(),
            Ok(None),
            "taken"
        );
        assert!(db.create_channel("a@b", None).await.unwrap().is_err());
        assert_eq!(
            db.find_channel("HIKING").await.unwrap().as_deref(),
            Some("Hiking")
        );
        assert_eq!(db.find_channel("nowhere").await.unwrap(), None);
        assert_eq!(db.list_channels().await.unwrap(), ["Hiking"]);
        assert!(db.delete_channel("hiking").await.unwrap());
        assert!(db.list_channels().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rooms_take_the_first_commit_of_each_epoch() {
        let db = Db::open_in_memory().await.unwrap();
        assert!(db.create_room("r", b"auth", b"info0", true).await.unwrap());
        assert!(
            !db.create_room("r", b"other", b"x", true).await.unwrap(),
            "made once"
        );
        assert!(
            db.create_room("channel", b"auth", b"info0", false)
                .await
                .unwrap()
        );
        assert!(!db.delete_room("channel").await.unwrap(), "channels stay");
        assert_eq!(
            db.commit_room("r", 0, b"c0", b"info1").await.unwrap(),
            Some(1)
        );
        assert_eq!(db.commit_room("r", 0, b"late", b"x").await.unwrap(), None);
        assert_eq!(
            db.room("r").await.unwrap(),
            Some((b"auth".to_vec(), 1, b"info1".to_vec()))
        );
        assert_eq!(
            db.room_commits("r", 0).await.unwrap(),
            [(0, b"c0".to_vec())]
        );
        assert!(db.delete_room("r").await.unwrap());
        assert_eq!(db.room("r").await.unwrap(), None);
        assert!(db.room_commits("r", 0).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn identities_devices_vaults_and_inboxes() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        let identity = IdentityInfo {
            identity_key: vec![1; 32],
            inbox_key: vec![2; 32],
            signature: vec![3; 64],
        };
        assert_eq!(db.identity(kim.id).await.unwrap(), None);
        assert_eq!(
            db.directory("kim").await.unwrap(),
            None,
            "not until keys are published"
        );
        db.set_identity(kim.id, &identity).await.unwrap();
        assert!(db.register_device("device01", kim.id, None).await.unwrap());
        let cert = DeviceCert {
            address: "kim@a.org".into(),
            device: "device01".into(),
            key: vec![4; 32],
            signature: vec![5; 64],
        };
        db.set_device_cert("device01", kim.id, &cert).await.unwrap();
        let (name, found, devices) = db.directory("KIM").await.unwrap().unwrap();
        assert_eq!(
            (name.as_str(), &found, devices.as_slice()),
            ("Kim", &identity, [cert.clone()].as_slice())
        );
        // Another account cannot take the device id.
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        assert!(!db.register_device("device01", sam.id, None).await.unwrap());
        // Starting over drops the old certificates.
        db.set_identity(kim.id, &identity).await.unwrap();
        assert!(db.device_certs(kim.id).await.unwrap().is_empty());

        assert_eq!(db.vault(kim.id).await.unwrap(), (0, None));
        assert_eq!(db.put_vault(kim.id, 0, b"one").await.unwrap(), Ok(1));
        assert_eq!(
            db.put_vault(kim.id, 0, b"stale").await.unwrap(),
            Err((1, Some(b"one".to_vec())))
        );
        assert_eq!(db.put_vault(kim.id, 1, b"two").await.unwrap(), Ok(2));

        let (user, item) = db.deliver("kim", b"sealed").await.unwrap().unwrap();
        assert_eq!(user, kim.id);
        assert_eq!(db.inbox(kim.id).await.unwrap(), std::slice::from_ref(&item));
        db.ack_inbox(sam.id, item.id).await.unwrap();
        assert_eq!(
            db.inbox(kim.id).await.unwrap().len(),
            1,
            "only its owner deletes it"
        );
        db.ack_inbox(kim.id, item.id).await.unwrap();
        assert!(db.inbox(kim.id).await.unwrap().is_empty());
        assert!(db.deliver("nobody", b"x").await.unwrap().is_none());
        db.set_disabled("Kim", true).await.unwrap();
        assert!(db.deliver("kim", b"x").await.unwrap().is_none());
        assert_eq!(db.directory("kim").await.unwrap(), None);
    }

    #[tokio::test]
    async fn passes_are_spent_once_and_limited() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        assert!(db.spend_pass(5, b"input").await.unwrap());
        assert!(!db.spend_pass(5, b"input").await.unwrap());
        assert!(db.take_passes(kim.id, 5, 60, 100).await.unwrap());
        assert!(!db.take_passes(kim.id, 5, 60, 100).await.unwrap());
        assert!(db.take_passes(kim.id, 5, 40, 100).await.unwrap());
        assert!(
            db.take_passes(kim.id, 6, 60, 100).await.unwrap(),
            "a new day"
        );
        assert!(!db.take_passes(kim.id, 7, 101, 100).await.unwrap());
    }

    #[tokio::test]
    async fn signups_wait_for_approval() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(
            db.signup_mode().await.unwrap(),
            heimdall_proto::SignupMode::Closed
        );
        db.set_signup_mode(heimdall_proto::SignupMode::Approval)
            .await
            .unwrap();
        assert_eq!(
            db.signup_mode().await.unwrap(),
            heimdall_proto::SignupMode::Approval
        );

        db.create_account(
            "Ana",
            "ana password",
            NewAccount::Pending {
                note: "Hi, I am Kim's sister".into(),
            },
        )
        .await
        .unwrap();
        // Not an account yet: cannot log in, cannot be found or added.
        assert!(matches!(
            db.verify("Ana", "ana password").await,
            Err(AuthError::Pending)
        ));
        assert!(db.find_user("Ana").await.unwrap().is_none());
        assert!(db.list_users().await.unwrap().is_empty());
        // But the name is taken.
        assert!(matches!(
            db.create_user("ana", "other password").await,
            Err(AuthError::Taken(_))
        ));

        let pending = db.pending_signups().await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            (pending[0].name.as_str(), pending[0].note.as_str()),
            ("Ana", "Hi, I am Kim's sister")
        );

        assert!(db.approve_signup("ana").await.unwrap());
        assert!(!db.approve_signup("ana").await.unwrap());
        db.verify("Ana", "ana password").await.unwrap();
        assert!(db.pending_signups().await.unwrap().is_empty());

        db.create_account(
            "Bo",
            "bo password",
            NewAccount::Pending {
                note: String::new(),
            },
        )
        .await
        .unwrap();
        assert!(db.reject_signup("Bo").await.unwrap());
        // Rejected requests are gone; approved accounts cannot be rejected.
        assert!(!db.reject_signup("Ana").await.unwrap());
        db.create_user("Bo", "bo password").await.unwrap();
    }

    #[tokio::test]
    async fn admins() {
        let db = Db::open_in_memory().await.unwrap();
        let root = db
            .create_account("Root", "root password", NewAccount::Active { admin: true })
            .await
            .unwrap();
        assert!(root.admin);
        db.create_user("Kim", "kim password").await.unwrap();
        assert!(!db.verify("Kim", "kim password").await.unwrap().admin);
        assert!(db.set_admin("kim", true).await.unwrap());
        assert!(db.verify("Kim", "kim password").await.unwrap().admin);
        let list = db.account_list().await.unwrap();
        assert!(list.iter().all(|a| a.admin));
    }

    #[tokio::test]
    async fn tokens() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();

        // Link tokens work once.
        let link = db.issue_token(kim.id, TokenKind::Link, "").await.unwrap();
        assert!(
            db.use_token(&link, TokenKind::Device)
                .await
                .unwrap()
                .is_none(),
            "kinds do not mix"
        );
        assert_eq!(
            db.use_token(&link, TokenKind::Link)
                .await
                .unwrap()
                .unwrap()
                .account
                .username,
            "Kim"
        );
        assert!(
            db.use_token(&link, TokenKind::Link)
                .await
                .unwrap()
                .is_none()
        );

        // Device tokens keep working and are listed and revocable.
        let device = db
            .issue_token(kim.id, TokenKind::Device, "Laptop")
            .await
            .unwrap();
        let used = db
            .use_token(&device, TokenKind::Device)
            .await
            .unwrap()
            .unwrap();
        assert!(
            db.use_token(&device, TokenKind::Device)
                .await
                .unwrap()
                .is_some()
        );
        let devices = db.devices(kim.id).await.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].label, "Laptop");
        assert!(devices[0].last_used_at.is_some());

        // Web sessions carry a CSRF value.
        let web = db.issue_token(kim.id, TokenKind::Web, "").await.unwrap();
        assert!(
            !db.use_token(&web, TokenKind::Web)
                .await
                .unwrap()
                .unwrap()
                .csrf
                .is_empty()
        );

        // Disabled accounts' tokens stop working.
        db.set_disabled("Kim", true).await.unwrap();
        assert!(
            db.use_token(&device, TokenKind::Device)
                .await
                .unwrap()
                .is_none()
        );
        db.set_disabled("Kim", false).await.unwrap();

        // Someone else cannot revoke Kim's device; Kim can.
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        assert!(!db.revoke_device(sam.id, used.token_id).await.unwrap());
        assert!(db.revoke_device(kim.id, used.token_id).await.unwrap());
        assert!(
            db.use_token(&device, TokenKind::Device)
                .await
                .unwrap()
                .is_none()
        );

        // Stored hashed: the token itself is nowhere in the table.
        let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM tokens")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        assert!(
            stored
                .iter()
                .all(|h| h.len() == 32 && h.as_slice() != web.as_bytes())
        );

        db.revoke_all_tokens(kim.id).await.unwrap();
        assert!(db.use_token(&web, TokenKind::Web).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn file_database_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("heimdall.db");
        {
            let db = Db::open(&path).await.unwrap();
            db.create_user("Kim", "correct horse").await.unwrap();
        }
        let db = Db::open(&path).await.unwrap();
        db.verify("Kim", "correct horse").await.unwrap();
    }
}
