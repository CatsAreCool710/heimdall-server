//! User accounts, stored in SQLite.
//!
//! Passwords are never stored, nor seen: each account keeps an OPAQUE
//! registration record (RFC 9807, see the hermod-opaque crate) that its
//! apps made, and the server's OPAQUE key is kept with its other secrets
//! (see [`Db::opaque_key`]).

use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::Context;
use hermod_proto::Reach;
use hermod_proto::moderation::ChannelState;
use hermod_proto::{DeviceCert, IdentityInfo, InboxItem, RoomCommit, ServerRole, SignedDeviceList};
use sqlx::Row;
use sqlx::sqlite::{
    SqliteAutoVacuum, SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteSynchronous,
};

pub use hermod_opaque::{MAX_PASSWORD_CHARS, MIN_PASSWORD_CHARS};

mod accounts;
mod across;
mod actions;
pub(crate) mod authority;
mod channel_control;
pub(crate) mod deletion;
mod dues;
mod federation;
mod freezes;
mod generations;
mod groups;
pub(crate) use groups::permits::Permit;
mod guests;
mod handoffs;
mod keylog;
mod listings;
mod messages;
mod name_controls;
mod notices;
mod ownership;
mod places;
mod reports;
mod retirements;
mod rotation;
mod security;
mod staff;
mod standing;
mod succession;
pub use freezes::RestrictionBy;
mod tickets;
mod uploads;
pub use accounts::NewInvite;
pub use across::{Waiting, hub_key};
pub use actions::WaitingWarning;
pub use federation::{RemoteAnswer, StoredKey, StoredPeer, StoredRemote, Traffic};
pub use guests::Guest;
pub use messages::{Kind, NewTurn, StoredTurn, Window};
pub use reports::{
    AuditEntry, KeptReport, MAX_REPORTS, MoreReport, NewReportRow, Passed, ReportTimes, Standing,
    Withdrawn,
};
pub use security::{
    BACKUP_CODES, Grant, GrantKind, GrantState, LoginRecord, StoredPasskey, TotpSecret,
    normalize_user_code,
};
pub use staff::{LinkChange, PublicLinks};
pub use tickets::{PAIR_SCOPE, TicketPass, contact_scope, ends_at, ticket_terms};

/// The schema, as sqlx migrations in `migrations/`, built into the program.
/// Each runs once, in order, and is checksummed: a released migration must
/// never change, so schema changes are always a new file.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Where to push to one device, with its keys (RFC 8291). The endpoint
/// and keys are secrets: anyone with the endpoint can wake the device, so
/// they are left out of its `Debug` form, and so out of logs.
#[derive(Clone, PartialEq, Eq)]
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
    /// A watch on a room, stored without the account.
    Watch { room: String, watch: String },
}

/// Most notes an inbox holds before new ones are turned away.
pub const MAX_INBOX: usize = 200;

/// Push watches one room may have.
const MAX_WATCHES_PER_ROOM: i64 = 64;

/// Days a push watch lasts unless its device sets it again.
pub const WATCH_DAYS: i64 = 30;

/// How many of a room's latest commits are kept: as many as one Fetch
/// passes on. A device further behind joins afresh from the GroupInfo.
pub const MAX_FETCH_COMMITS: u64 = 64;

/// Channels one account may put in the directory, ever.
pub const MAX_CHANNELS_PER_ACCOUNT: i64 = 100;

/// Rooms one account may start in a day. Each keeps a GroupInfo of up to
/// 256 KiB, and a room stays until it is closed.
pub const MAX_ROOMS_PER_DAY: i64 = 100;

/// Moves to or from a public name one channel may make in
/// [`NAME_MOVE_DAYS`] days. A move away from a name can keep that name
/// from being taken for [`hermod_proto::MOVED_ROOM_DAYS`], so without a
/// limit moves could be used to hold one name after another. Moves from
/// one invite-only room to another (to shut out someone banned) hold no
/// name and are not counted.
pub const MAX_NAME_MOVES: i64 = 5;

/// The days [`MAX_NAME_MOVES`] is counted over, from a channel's first
/// counted move.
pub const NAME_MOVE_DAYS: i64 = 30;

/// Copies of a channel's welcome message kept for one epoch. The server
/// cannot read them to tell which one the rules pin, so it keeps a few
/// from different members rather than only the first, which anyone in
/// the room could send to shut out the real one.
pub const MAX_WELCOME_COPIES: i64 = 3;

impl std::fmt::Debug for PushTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushTarget")
            .field("to", &self.to)
            .finish_non_exhaustive()
    }
}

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
    /// What the token may do, space separated: `read`, `talk`, `admin`,
    /// and, for the person's own Hermod apps, `account`.
    pub scopes: String,
    /// Given to another app through OAuth, rather than to a Hermod app
    /// the person logged in to themselves. Such apps may talk, but not
    /// change the account's keys, devices or what it keeps.
    pub app: bool,
}

impl TokenUse {
    pub fn allows(&self, scope: &str) -> bool {
        self.scopes.split_whitespace().any(|s| s == scope)
    }
}

/// Every scope: what first-party device tokens get.
pub const ALL_SCOPES: &str = "read talk admin";

/// An app registered for OAuth.
#[derive(Debug, Clone)]
pub struct OAuthClient {
    pub client_id: String,
    pub confidential: bool,
    pub name: String,
    pub website: String,
    pub redirect_uris: Vec<String>,
    pub scopes: String,
}

/// A device that stays logged in, as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub id: i64,
    pub label: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// Its encryption device, once it has one.
    pub key_device: Option<String>,
}

/// A new random secret: 256 bits, URL-safe text.
pub fn new_secret() -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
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
    /// Its place on the server's staff, if any: owner if the `owner`
    /// column says so, else admin if `admin` does, else moderator if
    /// `moderator` does.
    pub role: Option<ServerRole>,
    /// Moves on whenever all the account's logins must end (a new
    /// password, logging out everywhere, being disabled). A login that
    /// read an older one is no longer valid.
    pub auth_generation: i64,
    /// Suspended until this Unix time: it cannot log in before then. 0
    /// if it is not.
    pub suspended_until: i64,
    /// What the staff said when they suspended it, for the person.
    pub suspended_reason: String,
    /// Kept out of public channels.
    pub restricted: bool,
    /// Local to this server: other servers are told nothing of it, and
    /// it reaches none.
    pub local: bool,
    /// The server's admins made it local: the person cannot change it.
    pub local_locked: bool,
}

/// What the directory says of an account ([`Db::directory`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub name: String,
    pub identity: IdentityInfo,
    pub devices: Vec<DeviceCert>,
    pub device_list: Option<SignedDeviceList>,
    /// The account's sealed profile, as it sent it.
    pub profile: Option<Vec<u8>>,
    /// An admin approved it as a bot.
    pub bot: bool,
}

/// What someone making a channel with a blocked name is told.
pub const BLOCKED_NAME: &str = "That name cannot be used on this server.";

/// The columns an `Account` is read from.
const ACCOUNT_COLUMNS: &str = "id, username, disabled, admin, owner, moderator, auth_generation, suspended_until, suspended_reason, restricted, local_only, local_locked";

impl Account {
    /// The time its suspension ends and what the staff said, if it is
    /// suspended at `now`.
    pub fn suspension(&self, now: i64) -> Option<(i64, &str)> {
        (self.suspended_until > now).then_some((self.suspended_until, &*self.suspended_reason))
    }

    /// Whether it is one of the server's admins or owners.
    pub fn is_admin(&self) -> bool {
        self.role >= Some(ServerRole::Admin)
    }

    /// Whether it owns the server.
    pub fn is_owner(&self) -> bool {
        self.role == Some(ServerRole::Owner)
    }
}

/// A server role as people read it: Owner, Admin or Moderator.
/// [`ServerRole::name`] is the word on the wire, in lowercase.
pub fn role_word(role: ServerRole) -> &'static str {
    match role {
        ServerRole::Owner => "Owner",
        ServerRole::Admin => "Admin",
        ServerRole::Moderator => "Moderator",
    }
}

/// An account's role from its `owner`, `admin` and `moderator` columns.
fn role_from(r: &sqlx::sqlite::SqliteRow) -> Option<ServerRole> {
    if r.get::<i64, _>("owner") != 0 {
        Some(ServerRole::Owner)
    } else if r.get::<i64, _>("admin") != 0 {
        Some(ServerRole::Admin)
    } else if r.get::<i64, _>("moderator") != 0 {
        Some(ServerRole::Moderator)
    } else {
        None
    }
}

/// A channel put in the directory by [`Db::create_channel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewChannel {
    /// Its name as stored.
    pub name: String,
    /// The public name replaced an expired redirect after a rename.
    /// Anyone following the old room must open it again.
    pub took_over: bool,
}

/// A channel's move to a new room, as [`Db::move_channel`] makes it.
pub struct ChannelMove<'a> {
    /// The room it is in now.
    pub room: &'a str,
    /// The room it moves to.
    pub new_room: &'a str,
    /// Its name in the directory, or none for an invite-only channel.
    pub name: Option<&'a str>,
    /// Its admins and rules in the new room.
    pub state: &'a ChannelState,
    /// The old room's epoch the move note is sealed in.
    pub epoch: u64,
    /// The sealed move note.
    pub data: &'a [u8],
    /// The rules version and an admin's signature over the move.
    pub version: u64,
    pub signature: &'a [u8],
    /// Most public channels, and most invite-only ones, that one account
    /// may have ([`Maker::per_account`], [`Maker::private_per_account`]):
    /// a channel that changes kind is counted with its maker's channels
    /// of the new kind, where there must be room for it.
    pub per_account: u32,
    pub private_per_account: u32,
    /// The move opens the channel to other servers.
    pub open: bool,
    /// This server's domain: with a name, it says which rooms the name
    /// gives.
    pub domain: &'a str,
}

/// How far a channel reaches, from what is kept of it.
pub(crate) fn reach_of(local: bool) -> Reach {
    if local {
        Reach::Local
    } else {
        Reach::Federated
    }
}

/// The name of a public channel, or of a channel on the public list,
/// that `name` looks like without being it: one with the same skeleton
/// ([`hermod_proto::channel_skeleton`]), such as a Cyrillic letter in
/// place of a Latin one or a capital I for a small l. `own` is the room
/// of the channel the name is for, which does not count against itself,
/// or empty for a channel that is not made yet. The caller has already
/// found that the name itself is free.
pub(crate) async fn looks_like(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    name: &str,
    own: &str,
) -> anyhow::Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT name FROM channels
          WHERE skeleton = ?1 AND name IS NOT NULL AND room_id IS NOT ?2
          UNION ALL
         SELECT name FROM channel_listings WHERE skeleton = ?1 AND room != ?2
          LIMIT 1",
    )
    .bind(hermod_proto::channel_skeleton(name))
    .bind(own)
    .fetch_optional(&mut **tx)
    .await?)
}

/// What someone is told whose channel name looks like `other`, which a
/// public or listed channel has.
pub(crate) fn looks_too_much_like(other: &str) -> String {
    format!("That name looks too much like {other}, which already exists.")
}

/// The two rooms a public channel's name gives on the server of
/// `domain`: the one for a channel that lives on it only, which is also
/// the key a name on the public list is kept by, and the one for a
/// channel that other servers can reach.
pub(crate) fn name_rooms(name: &str, domain: &str) -> [String; 2] {
    [Reach::Local, Reach::Federated].map(|reach| hermod_proto::channel_room_id(name, domain, reach))
}

/// The rooms the channel now in `room` moved away from, following the
/// chain back: each moved to the next, and the last to `room`.
async fn moved_from(conn: &mut sqlx::SqliteConnection, room: &str) -> anyhow::Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "WITH RECURSIVE chain(room) AS (
             SELECT room FROM moved_rooms WHERE new_room = ?
             UNION SELECT m.room FROM moved_rooms m JOIN chain c ON m.new_room = c.room)
         SELECT room FROM chain",
    )
    .bind(room)
    .fetch_all(conn)
    .await?)
}

/// Deletes everything kept for a room: its group, commits, push watches,
/// stored history and settings, welcome message and moved record.
async fn forget_room(conn: &mut sqlx::SqliteConnection, room: &str) -> anyhow::Result<()> {
    generations::end(conn, room).await?;
    across::finish_followers(conn, room).await?;
    for sql in [
        "DELETE FROM moved_rooms WHERE room = ?",
        "DELETE FROM channel_members WHERE room = ?",
        "DELETE FROM join_tickets WHERE room = ?",
        "DELETE FROM channel_listings WHERE room = ?",
        "DELETE FROM join_requests WHERE room = ?",
        "DELETE FROM channel_servers WHERE room = ?",
    ] {
        sqlx::query(sql).bind(room).execute(&mut *conn).await?;
    }
    Ok(())
}

/// Who makes a channel, for [`Db::create_channel`] and
/// [`Db::create_private_channel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Maker {
    pub user_id: i64,
    /// Most public channels it may have made and still have; 0 for no
    /// limit. Server staff have none, and are not counted toward
    /// [`MAX_CHANNELS_PER_ACCOUNT`] either.
    pub per_account: u32,
    /// Most invite-only channels it may have made and still have, unless
    /// an admin gave the account its own number; 0 for no limit.
    pub private_per_account: u32,
    /// Server staff: no limit on how many channels.
    pub staff: bool,
}

/// What someone is told who has as many channels of a kind as one
/// account may have.
pub fn pool_full(private: bool, has: i64) -> String {
    let kind = if private { "invite-only" } else { "public" };
    format!(
        "You have {has} {kind} channels, the most this server allows one account. Deleting one frees a slot."
    )
}

/// The public channels account `user_id` made and still has, or the
/// invite-only ones: the two are counted apart.
async fn channels_of(
    conn: &mut sqlx::SqliteConnection,
    user_id: i64,
    private: bool,
) -> anyhow::Result<i64> {
    Ok(sqlx::query_scalar(if private {
        "SELECT COUNT(*) FROM channels WHERE created_by = ? AND name IS NULL"
    } else {
        "SELECT COUNT(*) FROM channels WHERE created_by = ? AND name IS NOT NULL"
    })
    .bind(user_id)
    .fetch_one(conn)
    .await?)
}

/// The most invite-only channels account `user_id` may have: its own
/// number where an admin gave it one, else `server`. 0 is no limit.
async fn private_pool(
    conn: &mut sqlx::SqliteConnection,
    user_id: i64,
    server: u32,
) -> anyhow::Result<u32> {
    let own: Option<Option<i64>> =
        sqlx::query_scalar("SELECT private_channels_most FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(conn)
            .await?;
    Ok(match own.flatten() {
        Some(own) => u32::try_from(own).unwrap_or(u32::MAX),
        None => server,
    })
}

/// Counts a channel made by `maker`, within `tx`, and notes it as theirs:
/// `Err` (with why, for the person) if it has made as many as it may, in
/// all ([`MAX_CHANNELS_PER_ACCOUNT`]) or of this kind that it still has
/// ([`Maker::per_account`] for public channels, the account's pool of
/// invite-only ones for those). Call before the channel is added.
async fn count_channel(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    maker: Maker,
    private: bool,
) -> anyhow::Result<Result<(), String>> {
    if maker.staff {
        return Ok(Ok(()));
    }
    let most = if private {
        private_pool(tx, maker.user_id, maker.private_per_account).await?
    } else {
        maker.per_account
    };
    if most > 0 {
        let has = channels_of(tx, maker.user_id, private).await?;
        if has >= i64::from(most) {
            return Ok(Err(pool_full(private, has)));
        }
    }
    let counted = sqlx::query(
        "UPDATE users SET channels_made = channels_made + 1 WHERE id = ? AND channels_made < ?",
    )
    .bind(maker.user_id)
    .bind(MAX_CHANNELS_PER_ACCOUNT)
    .execute(&mut **tx)
    .await?;
    if counted.rows_affected() == 0 {
        return Ok(Err(format!(
            "You have created {MAX_CHANNELS_PER_ACCOUNT} channels, the most one account can. Ask an Admin if you need more."
        )));
    }
    Ok(Ok(()))
}

/// What a suspension's message ends with: what the staff said, if
/// anything.
fn reason_words(reason: &str) -> String {
    match reason.trim() {
        "" => String::new(),
        reason => format!(". The Admins said: {reason}"),
    }
}

fn account_from(r: &sqlx::sqlite::SqliteRow) -> Account {
    Account {
        id: r.get("id"),
        username: r.get("username"),
        disabled: r.get::<i64, _>("disabled") != 0,
        role: role_from(r),
        auth_generation: r.get("auth_generation"),
        suspended_until: r.get("suspended_until"),
        suspended_reason: r.get("suspended_reason"),
        restricted: r.get::<i64, _>("restricted") != 0,
        local: r.get::<i64, _>("local_only") != 0,
        local_locked: r.get::<i64, _>("local_locked") != 0,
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
    #[error("Wrong address or password.")]
    BadCredentials,
    #[error("this account is disabled")]
    Disabled,
    /// Suspended until a Unix time, with what the staff said.
    #[error("this account is suspended until {}{}", crate::clock::utc_words(*.0), reason_words(.1))]
    Suspended(i64, String),
    #[error("this account is waiting for an Admin to approve it")]
    Pending,
    #[error("The username {0} is taken.")]
    Taken(String),
    /// The name looks like the one given, which an account has.
    #[error("That name looks too much like {0}, which already exists.")]
    LooksLike(String),
    #[error("{0}")]
    Invalid(String),
    #[error("The server is busy. Try again in a moment.")]
    Busy,
    #[error("That invite is not valid: it was used up, revoked or has expired.")]
    BadInvite,
    #[error("Too many failed logins for this account. Wait 15 minutes and try again.")]
    Locked,
    #[error("Too many attempts. Wait a minute and try again.")]
    TooMany,
    /// A login's steps came too far apart, or out of order.
    #[error("This login took too long or was already used. Start again.")]
    Expired,
    #[error("server error")]
    Internal(#[from] anyhow::Error),
}

#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
    permits: groups::permits::Permits,
}
impl Db {
    fn from_pool(pool: SqlitePool) -> Self {
        Self {
            pool,
            permits: Default::default(),
        }
    }
}

/// How many copies made before migrations are kept beside the database.
pub const BACKUPS_KEPT: usize = 3;

/// Where the copy made before migration number `first` goes: the
/// database's own name with `.before-NUMBER`, beside it.
pub fn backup_path(path: &Path, first: i64) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".before-{first:04}"));
    path.with_file_name(name)
}

/// The copies made before migrations that are beside the database,
/// oldest first.
pub fn backups(path: &Path) -> Vec<PathBuf> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let prefix = format!("{name}.before-");
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut found: Vec<(i64, PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let file = entry.file_name();
            let number = file.to_str()?.strip_prefix(&prefix)?.parse().ok()?;
            Some((number, entry.path()))
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, path)| path).collect()
}

impl Db {
    /// [`Db::open_with_backup`] as the server opens it, for tests.
    #[cfg(test)]
    pub async fn open(path: &Path) -> anyhow::Result<Self> {
        Self::open_with_backup(path, DATABASE_CONNECTIONS, true).await
    }

    /// Opens (creating if needed) the database file, with up to
    /// `connections` connections to it, and brings the schema up to date.
    /// With `backup`, a database whose layout is about to change is first copied to `PATH.before-NUMBER` beside it
    /// ([`backup_path`]), and only the last [`BACKUPS_KEPT`] copies are
    /// kept; without, it is changed as it is.
    pub async fn open_with_backup(
        path: &Path,
        connections: u32,
        backup: bool,
    ) -> anyhow::Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            // In WAL mode, NORMAL cannot corrupt the database: a power cut
            // can only lose the last moments' changes. FULL would wait on
            // the disk at every write.
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(5))
            .foreign_keys(true)
            // Deleted history is overwritten, not left in free pages, and
            // free pages go back to the file system (the sweep hands them
            // back). Auto-vacuum only takes for a new database.
            .pragma("secure_delete", "ON")
            .auto_vacuum(SqliteAutoVacuum::Incremental);
        let pool = SqlitePoolOptions::new()
            .max_connections(connections.max(1))
            .connect_with(options)
            .await
            .with_context(|| format!("opening database {}", path.display()))?;
        let db = Db::from_pool(pool);
        if backup {
            db.backup_before_migrating(path).await?;
        }
        db.migrate().await?;
        Ok(db)
    }

    /// The migrations this version of the server has that the database has
    /// not run yet, oldest first: their numbers and what they are called.
    pub async fn pending_migrations(&self) -> anyhow::Result<Vec<(i64, String)>> {
        self.pending_of(&MIGRATOR).await
    }

    /// The migrations of `migrator` that the database has not run yet,
    /// oldest first.
    async fn pending_of(
        &self,
        migrator: &sqlx::migrate::Migrator,
    ) -> anyhow::Result<Vec<(i64, String)>> {
        let applied = self.applied_migrations().await?;
        Ok(migrator
            .iter()
            .filter(|m| !m.migration_type.is_down_migration() && !applied.contains(&m.version))
            .map(|m| (m.version, m.description.to_string()))
            .collect())
    }

    /// The numbers of the migrations the database has run. None for a new
    /// database.
    async fn applied_migrations(&self) -> anyhow::Result<Vec<i64>> {
        let known: Option<(String,)> =
            sqlx::query_as("SELECT name FROM sqlite_master WHERE name = '_sqlx_migrations'")
                .fetch_optional(&self.pool)
                .await?;
        if known.is_none() {
            return Ok(Vec::new());
        }
        let rows: Vec<(i64,)> =
            sqlx::query_as("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows.into_iter().map(|(v,)| v).collect())
    }

    /// Copies a database that is about to be migrated, with `VACUUM INTO`
    /// (a consistent copy, whatever else has the file open), and deletes
    /// all but the newest copies. A new database has nothing to keep.
    /// Gives the copy made, if one was.
    async fn backup_before_migrating(&self, path: &Path) -> anyhow::Result<Option<PathBuf>> {
        self.backup_before(path, &MIGRATOR).await
    }

    /// [`Db::backup_before_migrating`], for the migrations of `migrator`.
    async fn backup_before(
        &self,
        path: &Path,
        migrator: &sqlx::migrate::Migrator,
    ) -> anyhow::Result<Option<PathBuf>> {
        if self.applied_migrations().await?.is_empty() {
            return Ok(None);
        }
        let Some((first, _)) = self.pending_of(migrator).await?.into_iter().next() else {
            return Ok(None);
        };
        let copy = backup_path(path, first);
        // Left by an update that did not finish: the database is as it
        // was then, or newer.
        match std::fs::remove_file(&copy) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("replacing {}", copy.display()));
            }
            _ => {}
        }
        sqlx::query("VACUUM INTO ?")
            .bind(copy.to_string_lossy().to_string())
            .execute(&self.pool)
            .await
            .with_context(|| {
                format!(
                    "copying the database to {} before updating it (set [database] backup_before_migrate = false to update without a copy)",
                    copy.display()
                )
            })?;
        tracing::info!(
            "copied the database to {} before updating its layout",
            copy.display()
        );
        for old in backups(path).into_iter().rev().skip(BACKUPS_KEPT) {
            match std::fs::remove_file(&old) {
                Ok(()) => tracing::info!("deleted the older copy {}", old.display()),
                Err(e) => tracing::warn!("could not delete the older copy {}: {e}", old.display()),
            }
        }
        Ok(Some(copy))
    }

    /// Opens the database file only to read it, as it is, for checks such
    /// as `hermod-server config check`: nothing is created or migrated.
    pub async fn open_read_only(path: &Path) -> anyhow::Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .with_context(|| format!("opening database {}", path.display()))?;
        Ok(Db::from_pool(pool))
    }

    /// Closes the database: waits for what is being written, then lets go
    /// of the file. Every copy of this `Db` is closed with it.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// A private in-memory database, for tests.
    pub async fn open_in_memory() -> anyhow::Result<Self> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:")?;
        // In-memory databases are per connection, so keep exactly one.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        let db = Db::from_pool(pool);
        db.migrate().await?;
        Ok(db)
    }

    pub(crate) async fn migrate(&self) -> anyhow::Result<()> {
        // A database a newer server has migrated has migrations this one
        // does not know, and sqlx refuses it rather than guess.
        MIGRATOR
            .run(&self.pool)
            .await
            .context("updating the database schema (is the server older than the database?)")?;
        self.index_blocked_names().await?;
        self.prepare_observer_storage().await
    }

    /// Begins a transaction that reads before it writes. IMMEDIATE takes
    /// the write lock at the start, waiting the busy timeout for it if
    /// another connection holds it. A plain (deferred) transaction would
    /// read first and only then ask for the lock, and in WAL mode it fails
    /// at once with SQLITE_BUSY if another connection wrote in between:
    /// waiting cannot help, since what it read may be out of date.
    /// Transactions whose first statement writes take the lock there and
    /// have no such trouble, so they begin plainly.
    async fn begin_write(&self) -> anyhow::Result<sqlx::Transaction<'static, sqlx::Sqlite>> {
        Ok(self.pool.begin_with("BEGIN IMMEDIATE").await?)
    }

    /// Creates an ordinary, active account with a password, for the
    /// command line and tests (see [`Db::create_account`]).
    pub async fn create_user(&self, username: &str, password: &str) -> Result<Account, AuthError> {
        self.create_account(
            username,
            password,
            NewAccount::Active { admin: false },
            false,
        )
        .await
    }

    /// Creates an account with a password, for the server's own command
    /// line (and tests): it plays both sides of OPAQUE here, with the
    /// server's key, and keeps only the record; the password goes no
    /// further. Apps and web pages never send passwords: they make the
    /// record themselves ([`crate::accounts::signup_start`]). `local`
    /// makes it local to this server from the start.
    pub async fn create_account(
        &self,
        username: &str,
        password: &str,
        kind: NewAccount,
        local: bool,
    ) -> Result<Account, AuthError> {
        let username = check_username(username)?;
        hermod_opaque::check_new_password(password).map_err(AuthError::Invalid)?;
        let record = self.local_record(&username, password).await?;
        self.create_account_with_record(&username, &record, kind, None, local)
            .await
    }

    /// Makes the OPAQUE record for `password` here, with both sides of
    /// OPAQUE in this process: for the command line and tests.
    async fn local_record(&self, username: &str, password: &str) -> Result<Vec<u8>, AuthError> {
        let key = self.opaque_key().await?;
        let (password, id) = (password.to_string(), crate::db::opaque_credential(username));
        // Argon2 is slow on purpose: off the async workers.
        tokio::task::spawn_blocking(move || hermod_opaque::register_locally(&key, &password, &id))
            .await
            .map_err(anyhow::Error::from)?
            .map_err(|e| AuthError::Invalid(e.to_string()))
    }

    /// Makes an account whose password is set by the OPAQUE registration
    /// `record`, using up one use of the server invitation with code
    /// `invite` if one is given: the account is only made if the
    /// invitation is still good, and the invitation only used if the
    /// account is made.
    pub async fn create_account_with_record(
        &self,
        username: &str,
        record: &[u8],
        kind: NewAccount,
        invite: Option<&str>,
        local: bool,
    ) -> Result<Account, AuthError> {
        let username = check_username(username)?;
        let (admin, pending, note) = match kind {
            NewAccount::Active { admin } => (admin, false, String::new()),
            NewAccount::Pending { note } => (false, true, note.chars().take(500).collect()),
        };
        let mut tx = self.pool.begin().await.map_err(anyhow::Error::from)?;
        if let Some(code) = invite {
            let used: Option<i64> = sqlx::query_scalar(
                "UPDATE invites SET uses_left = uses_left - 1, used = used + 1
                  WHERE hash = ? AND uses_left > 0 AND expires_at > unixepoch() RETURNING id",
            )
            .bind(token_hash(code.trim()))
            .fetch_optional(&mut *tx)
            .await
            .map_err(anyhow::Error::from)?;
            if used.is_none() {
                return Err(AuthError::BadInvite);
            }
        }
        // One statement, so that two sign-ups at once cannot both take
        // names that look alike: the account is made only if no other
        // account's name has its skeleton. The same name written
        // another way is left to the unique key, which says "taken".
        let name_key = hermod_proto::user_key(&username);
        let skeleton = hermod_proto::account_skeleton(&username);
        let result = sqlx::query(
            "INSERT INTO users
                 (username, name_key, opaque_record, admin, pending, signup_note, local_only,
                  skeleton)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
              WHERE NOT EXISTS
                    (SELECT 1 FROM users WHERE skeleton = ?8 AND name_key != ?2)",
        )
        .bind(&username)
        .bind(&name_key)
        .bind(record)
        .bind(admin as i64)
        .bind(pending as i64)
        .bind(note)
        .bind(local as i64)
        .bind(&skeleton)
        .execute(&mut *tx)
        .await;
        if let Ok(done) = &result
            && done.rows_affected() == 0
        {
            // Dropping the transaction gives a used invitation back.
            let other: Option<String> = sqlx::query_scalar(
                "SELECT username FROM users WHERE skeleton = ? AND name_key != ? LIMIT 1",
            )
            .bind(&skeleton)
            .bind(&name_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(anyhow::Error::from)?;
            return Err(AuthError::LooksLike(other.unwrap_or_default()));
        }
        let result = match result {
            Ok(done) => tx.commit().await.map(|()| done),
            Err(e) => Err(e),
        };
        match result {
            Ok(done) => Ok(Account {
                id: done.last_insert_rowid(),
                username,
                disabled: false,
                role: admin.then_some(ServerRole::Admin),
                auth_generation: 0,
                suspended_until: 0,
                suspended_reason: String::new(),
                restricted: false,
                local,
                local_locked: false,
            }),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
                Err(AuthError::Taken(username))
            }
            Err(e) => Err(AuthError::Internal(e.into())),
        }
    }

    /// Whether `name` is taken, by an account or a sign-up waiting for
    /// approval.
    pub async fn name_taken(&self, name: &str) -> anyhow::Result<bool> {
        let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM users WHERE name_key = ?")
            .bind(hermod_proto::user_key(name))
            .fetch_optional(&self.pool)
            .await?;
        Ok(found.is_some())
    }

    /// The name of an account that `name` looks like
    /// ([`hermod_proto::account_skeleton`]) and is not: a new account
    /// cannot have such a name.
    pub async fn account_looks_like(&self, name: &str) -> anyhow::Result<Option<String>> {
        Ok(sqlx::query_scalar(
            "SELECT username FROM users WHERE skeleton = ? AND name_key != ? LIMIT 1",
        )
        .bind(hermod_proto::account_skeleton(name))
        .bind(hermod_proto::user_key(name))
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Whether a server invitation's code is still good, without using it.
    pub async fn invite_valid(&self, code: &str) -> anyhow::Result<bool> {
        let found: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM invites WHERE hash = ? AND uses_left > 0 AND expires_at > unixepoch()",
        )
        .bind(token_hash(code.trim()))
        .fetch_optional(&self.pool)
        .await?;
        Ok(found.is_some())
    }

    /// Checks a username and password with both sides of an OPAQUE login
    /// run here, as [`Db::create_account`] makes them: for tests, which
    /// check a password was set. Logins themselves go through
    /// [`crate::AppState`], with the password on the client.
    #[doc(hidden)]
    pub async fn verify(&self, username: &str, password: &str) -> Result<Account, AuthError> {
        let key = self.opaque_key().await?;
        let found = self.login_record(username).await?;
        let record = found.as_ref().map(|f| f.record.clone());
        let (password, id) = (password.to_string(), crate::db::opaque_credential(username));
        let ok = tokio::task::spawn_blocking(move || {
            let (client, request) = hermod_opaque::login_start(&password)?;
            let (server, response) =
                hermod_opaque::login_response(&key, record.as_deref(), &request, &id)?;
            let finalization = client.finish(&password, &response)?;
            server.finish(&finalization)
        })
        .await
        .map_err(anyhow::Error::from)?
        .is_ok();
        match found {
            Some(f) if ok && f.pending => Err(AuthError::Pending),
            Some(f) if ok && f.account.disabled => Err(AuthError::Disabled),
            Some(f) if ok && f.account.suspension(crate::history::now()).is_some() => Err(
                AuthError::Suspended(f.account.suspended_until, f.account.suspended_reason),
            ),
            Some(f) if ok => Ok(f.account),
            _ => Err(AuthError::BadCredentials),
        }
    }

    /// Sets a new password from the server's command line (OPAQUE run
    /// here, as in [`Db::create_account`]). Every login of the account
    /// ends: its tokens go, and its auth generation moves on, so
    /// connections that are open end too.
    pub async fn set_password(&self, username: &str, password: &str) -> Result<(), AuthError> {
        hermod_opaque::check_new_password(password).map_err(AuthError::Invalid)?;
        let Some(found) = self.login_record(username).await? else {
            return Err(AuthError::Invalid(format!("No account named {username}.")));
        };
        let record = self.local_record(&found.account.username, password).await?;
        let mut tx = self.pool.begin().await.map_err(anyhow::Error::from)?;
        sqlx::query(
            "UPDATE users SET opaque_record = ?, auth_generation = auth_generation + 1 WHERE id = ?",
        )
        .bind(record)
        .bind(found.account.id)
        .execute(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?;
        sqlx::query("DELETE FROM tokens WHERE user_id = ?")
            .bind(found.account.id)
            .execute(&mut *tx)
            .await
            .map_err(anyhow::Error::from)?;
        tx.commit().await.map_err(anyhow::Error::from)?;
        Ok(())
    }

    /// Disables or enables an account. Disabling moves its auth generation
    /// on, which ends its open connections.
    pub async fn set_disabled(
        &self,
        by: RestrictionBy<'_>,
        username: &str,
        disabled: bool,
    ) -> anyhow::Result<bool> {
        self.change_freeze(
            by,
            username,
            freezes::Change::Disable(disabled),
            crate::history::now(),
        )
        .await
    }

    /// Deletes an account. Its open reports go with it, and its name
    /// goes out of what the server remembers of its other reports.
    pub async fn delete_user(&self, username: &str) -> anyhow::Result<bool> {
        let key = hermod_proto::user_key(username);
        let mut tx = self.begin_write().await?;
        let id: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE name_key = ?")
            .bind(&key)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(id) = id else {
            return Ok(false);
        };
        self.erase(&mut tx, id).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn erase_settled(&self, id: i64, config: &crate::Config) -> anyhow::Result<()> {
        let (key, signer) =
            crate::federation::keys::signing_key(self, &config.federation, crate::history::now())
                .await?;
        let mut tx = self.begin_write().await?;
        let fenced: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM account_lifetimes WHERE account=? AND fenced)",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        anyhow::ensure!(fenced, "Account settlement is incomplete.");
        Self::check_settled(&mut tx, id).await?;
        groups::terminal::close(&mut tx, id, &config.domain, &key, &signer, &self.permits).await?;
        self.erase(&mut tx, id).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn erase(
        &self,
        conn: &mut sqlx::Transaction<'static, sqlx::Sqlite>,
        id: i64,
    ) -> anyhow::Result<()> {
        Self::check_settled(conn, id).await?;
        let occupied: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM account_lifetimes a
            JOIN group_admissions g ON g.lifetime=a.incarnation WHERE a.account=?
            AND NOT EXISTS(SELECT 1 FROM closed_lifetimes l WHERE l.lifetime=a.incarnation))",
        )
        .bind(id)
        .fetch_one(&mut **conn)
        .await?;
        anyhow::ensure!(!occupied, "Account settlement is incomplete.");
        self.lapse_all(conn, id).await?;
        Self::forget_reporter(conn, id).await?;
        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id)
            .execute(&mut **conn)
            .await?;
        Ok(())
    }

    /// An active account by name. Sign-ups still waiting for approval are
    /// not accounts yet, so they are not found.
    pub async fn find_user(&self, username: &str) -> anyhow::Result<Option<Account>> {
        let sql = format!("SELECT {ACCOUNT_COLUMNS} FROM users WHERE name_key = ? AND pending = 0");
        let row = sqlx::query(&sql)
            .bind(hermod_proto::user_key(username))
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

    /// Makes an account an admin, or takes its admin rights: never an
    /// owner's, who stays an admin while an owner. False if there is no
    /// such account, or it is an owner.
    pub async fn set_admin(&self, username: &str, admin: bool) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET admin = ? WHERE name_key = ? AND pending = 0 AND (owner = 0 OR ? = 1)",
        )
        .bind(admin as i64)
        .bind(hermod_proto::user_key(username))
        .bind(admin as i64)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Makes an account an owner, and so an admin, or takes its owner
    /// rights; it stays an admin. False if there is no such account.
    pub async fn set_owner(&self, username: &str, owner: bool) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET owner = ?, admin = CASE WHEN ? = 1 THEN 1 ELSE admin END WHERE name_key = ? AND pending = 0",
        )
        .bind(owner as i64)
        .bind(owner as i64)
        .bind(hermod_proto::user_key(username))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Makes an account one of the server's moderators, or takes that
    /// away. An admin or owner stays one. False if there is no such
    /// account.
    pub async fn set_moderator(&self, username: &str, moderator: bool) -> anyhow::Result<bool> {
        let done = sqlx::query("UPDATE users SET moderator = ? WHERE name_key = ? AND pending = 0")
            .bind(moderator as i64)
            .bind(hermod_proto::user_key(username))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Gives an account that does not own the server the role `role`
    /// (moderator, admin or none). Owners are made with [`Db::set_owner`]
    /// alone. False if there is no such account, or it is an owner.
    pub async fn set_role(&self, username: &str, role: Option<ServerRole>) -> anyhow::Result<bool> {
        anyhow::ensure!(
            role != Some(ServerRole::Owner),
            "owners are made with set_owner"
        );
        let done = sqlx::query(
            "UPDATE users SET admin = ?, moderator = ? WHERE name_key = ? AND pending = 0 AND owner = 0",
        )
        .bind((role == Some(ServerRole::Admin)) as i64)
        .bind((role == Some(ServerRole::Moderator)) as i64)
        .bind(hermod_proto::user_key(username))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    // --- sign-ups -------------------------------------------------------

    pub async fn signup_mode(&self) -> anyhow::Result<hermod_proto::SignupMode> {
        Ok(self
            .setting("signups")
            .await?
            .as_deref()
            .and_then(hermod_proto::SignupMode::parse)
            .unwrap_or_default())
    }

    pub async fn set_signup_mode(&self, mode: hermod_proto::SignupMode) -> anyhow::Result<()> {
        self.set_setting("signups", mode.as_str()).await
    }

    pub async fn pending_signups(&self) -> anyhow::Result<Vec<hermod_proto::PendingSignup>> {
        let rows = sqlx::query("SELECT username, signup_note, created_at FROM users WHERE pending = 1 ORDER BY created_at, username")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .into_iter()
            .map(|r| hermod_proto::PendingSignup {
                name: r.get("username"),
                note: r.get("signup_note"),
                requested_at: r.get("created_at"),
            })
            .collect())
    }

    /// Lets a waiting sign-up in. Returns false if there is no such request.
    pub async fn approve_signup(&self, username: &str) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "UPDATE users SET pending = 0, signup_note = '' WHERE name_key = ? AND pending = 1",
        )
        .bind(hermod_proto::user_key(username))
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Turns a waiting sign-up away, deleting it.
    pub async fn reject_signup(&self, username: &str) -> anyhow::Result<bool> {
        let done = sqlx::query("DELETE FROM users WHERE name_key = ? AND pending = 1")
            .bind(hermod_proto::user_key(username))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    /// Active accounts, as admins see them: names and standing only.
    pub async fn account_list(&self) -> anyhow::Result<Vec<hermod_proto::AccountInfo>> {
        let rows = sqlx::query(
            "SELECT username, admin, owner, moderator, disabled, bot, suspended_until, restricted, local_only, local_locked FROM users WHERE pending = 0 ORDER BY username",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| hermod_proto::AccountInfo {
                name: r.get("username"),
                role: role_from(&r),
                disabled: r.get("disabled"),
                bot: r.get("bot"),
                suspended_until: Some(r.get::<i64, _>("suspended_until"))
                    .filter(|until| *until > crate::history::now()),
                restricted: r.get("restricted"),
                local: r.get("local_only"),
                local_locked: r.get("local_locked"),
            })
            .collect())
    }

    // --- bots -------------------------------------------------------------

    /// Whether an account is marked as a bot, and whether it asked to be.
    pub async fn bot_state(&self, user_id: i64) -> anyhow::Result<(bool, bool)> {
        let row = sqlx::query("SELECT bot, bot_asked IS NOT NULL AS asked FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?;
        Ok((row.get("bot"), row.get("asked")))
    }

    /// An account asks to be marked as a bot, saying what it does; asking
    /// again replaces what it said. Nothing changes for one already
    /// marked.
    pub async fn ask_bot(&self, user_id: i64, about: &str) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE users SET bot_about = ?, bot_asked = unixepoch() WHERE id = ? AND bot = 0",
        )
        .bind(about)
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Takes an account's bot mark, or its request, away.
    pub async fn drop_bot(&self, user_id: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET bot = 0, bot_about = NULL, bot_asked = NULL WHERE id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Requests to be marked as a bot, oldest first.
    pub async fn pending_bots(&self) -> anyhow::Result<Vec<hermod_proto::PendingBot>> {
        let rows = sqlx::query(
            "SELECT username, bot_about, bot_asked FROM users \
              WHERE bot_asked IS NOT NULL AND bot = 0 AND pending = 0 ORDER BY bot_asked, username",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| hermod_proto::PendingBot {
                name: r.get("username"),
                about: r.get::<Option<String>, _>("bot_about").unwrap_or_default(),
                requested_at: r.get("bot_asked"),
            })
            .collect())
    }

    /// Marks an account that asked as a bot. Returns its id, or `None`
    /// if it did not ask.
    pub async fn approve_bot(&self, username: &str) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "UPDATE users SET bot = 1, bot_asked = NULL \
              WHERE name_key = ? AND bot_asked IS NOT NULL RETURNING id",
        )
        .bind(hermod_proto::user_key(username))
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Turns a bot request down, or takes an account's mark away. Returns
    /// its id, or `None` if it was neither marked nor asking.
    pub async fn reject_bot(&self, username: &str) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "UPDATE users SET bot = 0, bot_about = NULL, bot_asked = NULL \
              WHERE name_key = ? AND (bot = 1 OR bot_asked IS NOT NULL) RETURNING id",
        )
        .bind(hermod_proto::user_key(username))
        .fetch_optional(&self.pool)
        .await?)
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

    pub async fn delete_setting(&self, key: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM settings WHERE key = ?")
            .bind(key)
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
              WHERE u.id = ? AND u.disabled = 0 AND u.suspended_until <= unixepoch() AND t.expires_at > unixepoch()",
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

    /// Narrows what a token may do to `scopes`.
    pub async fn set_token_scopes(&self, token_id: i64, scopes: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE tokens SET scopes = ? WHERE id = ?")
            .bind(scopes)
            .bind(token_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Checks a token. Expired tokens, and tokens of disabled accounts, do
    /// not count. A link token is used up by this; a device token's time
    /// is extended.
    ///
    /// A browser session does not count while its account is suspended:
    /// the web pages are closed to it, the staff's among them. A device
    /// or link token of a suspended account is still found, so that the
    /// login can say until when ([`Account::suspension`]): whoever asks
    /// with one checks that.
    pub async fn use_token(
        &self,
        token: &str,
        kind: TokenKind,
    ) -> anyhow::Result<Option<TokenUse>> {
        let sql = format!(
            "SELECT t.id AS token_id, t.csrf, t.scopes, t.client_id IS NOT NULL AS app, u.{} FROM tokens t JOIN users u ON u.id = t.user_id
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
            scopes: row.get("scopes"),
            app: row.get::<i64, _>("app") != 0,
        };
        if matches!(kind, TokenKind::Web)
            && found.account.suspension(crate::history::now()).is_some()
        {
            return Ok(None);
        }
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

    /// Whether a token is still there and unexpired: a login checks this
    /// again once it is in, in case the token was revoked meanwhile.
    pub async fn token_alive(&self, token_id: i64) -> anyhow::Result<bool> {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM tokens WHERE id = ? AND expires_at > unixepoch()")
                .bind(token_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(found.is_some())
    }

    pub async fn revoke_token(&self, token_id: i64) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM tokens WHERE id = ?")
            .bind(token_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Ends a device token and nothing else: the device it kept logged
    /// in stays known, with its certificate, as one that logged in with
    /// the password. (Deleting the token alone would take the device
    /// with it.)
    pub async fn end_login(&self, token_id: i64) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE devices SET token_id = NULL WHERE token_id = ?")
            .bind(token_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM tokens WHERE id = ?")
            .bind(token_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Ends every session and device of an account, open connections too
    /// (its auth generation moves on).
    pub async fn revoke_all_tokens(&self, user_id: i64) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM tokens WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE users SET auth_generation = auth_generation + 1 WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Ends web-page logins: one account's, or everyone's with `None`.
    /// Each browser is asked to log in again at its next page. Apps stay
    /// logged in. Returns how many were ended.
    pub async fn end_web_logins(&self, user_id: Option<i64>) -> anyhow::Result<u64> {
        let done =
            sqlx::query("DELETE FROM tokens WHERE kind = 'web' AND (?1 IS NULL OR user_id = ?1)")
                .bind(user_id)
                .execute(&self.pool)
                .await?;
        Ok(done.rows_affected())
    }

    /// Ends every login of every account: browsers, devices that stay
    /// logged in, apps let in through OAuth, unused login links, and open
    /// connections (every auth generation moves on).
    pub async fn end_every_login(&self) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM tokens").execute(&mut *tx).await?;
        sqlx::query("UPDATE users SET auth_generation = auth_generation + 1")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The accounts in use (not waiting for approval) among `ids`, by id.
    pub async fn accounts_by_ids(
        &self,
        ids: &[i64],
    ) -> anyhow::Result<std::collections::HashMap<i64, Account>> {
        let sql = format!(
            "SELECT {ACCOUNT_COLUMNS} FROM users WHERE pending = 0 AND id IN (SELECT value FROM json_each(?))"
        );
        let rows = sqlx::query(&sql)
            .bind(serde_json::to_string(ids)?)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(account_from).map(|a| (a.id, a)).collect())
    }

    /// Which of the tokens `ids` are still there and unexpired.
    pub async fn live_tokens(&self, ids: &[i64]) -> anyhow::Result<std::collections::HashSet<i64>> {
        let found: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM tokens WHERE expires_at > unixepoch() AND id IN (SELECT value FROM json_each(?))",
        )
        .bind(serde_json::to_string(ids)?)
        .fetch_all(&self.pool)
        .await?;
        Ok(found.into_iter().collect())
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
            "SELECT t.id, t.label, t.created_at, t.last_used_at,
                    (SELECT d.id FROM devices d WHERE d.token_id = t.id LIMIT 1) AS key_device
               FROM tokens t
              WHERE t.user_id = ? AND t.kind = 'device' AND t.expires_at > unixepoch()
              ORDER BY t.created_at DESC, t.id DESC",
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
                key_device: r.get("key_device"),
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

    // --- OAuth apps -------------------------------------------------------

    /// Registers an app. Returns its client id, and its secret if it
    /// asked for one (a confidential client).
    pub async fn register_client(
        &self,
        name: &str,
        website: &str,
        redirect_uris: &[String],
        scopes: &str,
        confidential: bool,
    ) -> anyhow::Result<(String, Option<String>)> {
        let client_id = new_secret();
        let secret = confidential.then(new_secret);
        sqlx::query(
            "INSERT INTO oauth_clients (client_id, secret_hash, name, website, redirect_uris, scopes) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&client_id)
        .bind(secret.as_deref().map(token_hash))
        .bind(name)
        .bind(website)
        .bind(redirect_uris.join("
"))
        .bind(scopes)
        .execute(&self.pool)
        .await?;
        Ok((client_id, secret))
    }

    pub async fn oauth_client(&self, client_id: &str) -> anyhow::Result<Option<OAuthClient>> {
        let row = sqlx::query(
            "SELECT client_id, secret_hash IS NOT NULL AS confidential, name, website, redirect_uris, scopes
               FROM oauth_clients WHERE client_id = ?",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| OAuthClient {
            client_id: r.get("client_id"),
            confidential: r.get::<i64, _>("confidential") != 0,
            name: r.get("name"),
            website: r.get("website"),
            redirect_uris: r
                .get::<String, _>("redirect_uris")
                .lines()
                .map(str::to_string)
                .collect(),
            scopes: r.get("scopes"),
        }))
    }

    /// Whether `secret` is the app's secret.
    pub async fn client_secret_ok(&self, client_id: &str, secret: &[u8]) -> anyhow::Result<bool> {
        use subtle::ConstantTimeEq;
        let stored: Option<Option<Vec<u8>>> =
            sqlx::query_scalar("SELECT secret_hash FROM oauth_clients WHERE client_id = ?")
                .bind(client_id)
                .fetch_optional(&self.pool)
                .await?;
        let Some(Some(stored)) = stored else {
            return Ok(false);
        };
        let given = token_hash(&String::from_utf8_lossy(secret));
        Ok(bool::from(stored.ct_eq(&given)))
    }

    /// Keeps an authorization code until `expires_at`.
    pub async fn save_code(
        &self,
        code: &str,
        grant_json: &str,
        expires_at: i64,
    ) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO oauth_codes (hash, grant_json, expires_at) VALUES (?, ?, ?)")
            .bind(token_hash(code))
            .bind(grant_json)
            .bind(expires_at)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Uses up an authorization code: only the first try gets its grant.
    pub async fn take_code(&self, code: &str) -> anyhow::Result<Option<String>> {
        Ok(sqlx::query_scalar(
            "DELETE FROM oauth_codes WHERE hash = ? AND expires_at > unixepoch() RETURNING grant_json",
        )
        .bind(token_hash(code))
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Gives an app a token for an account. It works like a device token
    /// (the account page lists it, by the app's name) but only for
    /// `scopes`. None if the app is gone.
    pub async fn issue_app_token(
        &self,
        user_id: i64,
        client_id: &str,
        scopes: &str,
    ) -> anyhow::Result<Option<String>> {
        let token = new_secret();
        let done = sqlx::query(
            "INSERT INTO tokens (hash, user_id, kind, label, client_id, scopes, expires_at)
             SELECT ?, ?, 'device', substr(name, 1, 100), id, ?, unixepoch() + ? FROM oauth_clients WHERE client_id = ?",
        )
        .bind(token_hash(&token))
        .bind(user_id)
        .bind(scopes)
        .bind(DEVICE_SECONDS)
        .bind(client_id)
        .execute(&self.pool)
        .await?;
        Ok((done.rows_affected() == 1).then_some(token))
    }

    /// Revokes a token an app holds (RFC 7009): only that app's own.
    /// Returns the account and token id, if there was one, so its
    /// connections can be closed.
    pub async fn revoke_app_token(
        &self,
        client_id: &str,
        token: &str,
    ) -> anyhow::Result<Option<(i64, i64)>> {
        let row = sqlx::query(
            "DELETE FROM tokens WHERE hash = ? AND client_id = (SELECT id FROM oauth_clients WHERE client_id = ?)
             RETURNING user_id, id",
        )
        .bind(token_hash(token))
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| (r.get("user_id"), r.get("id"))))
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

    /// An account's published keys as stored, for [`Db::replace_identity`].
    pub async fn identity_stored(&self, user_id: i64) -> anyhow::Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT identity FROM users WHERE id = ?")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await?
                .flatten(),
        )
    }

    /// Publishes an account's keys. A new identity makes every device
    /// certificate signed with the old one worthless, so they all go.
    #[cfg(test)]
    pub async fn set_identity(&self, user_id: i64, identity: &IdentityInfo) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET identity = ?, device_list = NULL, device_list_version = 0, profile = NULL WHERE id = ?")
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

    /// Publishes an account's keys only if what is stored is still
    /// `expected` (as [`Db::identity_stored`] gave it), so two devices
    /// changing them at once cannot both think they won. False if another
    /// got there first. Every device's certificate goes; `cert` (this
    /// device's, under the new keys) and `list` (the device list they
    /// signed, with its version) are kept in the same transaction, so a
    /// lookup never finds the new keys without them. The caller has
    /// checked both.
    /// `logged` goes into the key log, from its place `log_size`, in the
    /// same transaction ([`crate::keylog`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn replace_identity(
        &self,
        user_id: i64,
        expected: Option<&str>,
        identity: &IdentityInfo,
        cert: Option<&DeviceCert>,
        list: Option<(u64, &SignedDeviceList)>,
        log_size: u64,
        logged: &[Vec<u8>],
    ) -> anyhow::Result<bool> {
        let list = match list {
            Some((version, list)) => Some((i64::try_from(version)?, serde_json::to_string(list)?)),
            None => None,
        };
        let mut tx = self.pool.begin().await?;
        // A profile signed with the old keys no longer checks out.
        let done = sqlx::query("UPDATE users SET identity = ?, device_list = ?, device_list_version = ?, profile = NULL WHERE id = ? AND identity IS ?")
            .bind(serde_json::to_string(identity)?)
            .bind(list.as_ref().map(|(_, json)| json.as_str()))
            .bind(list.as_ref().map_or(0, |(version, _)| *version))
            .bind(user_id)
            .bind(expected)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query("UPDATE devices SET cert = NULL WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        if expected.is_some_and(|old| {
            serde_json::from_str::<IdentityInfo>(old)
                .ok()
                .is_none_or(|i| i.identity_key != identity.identity_key)
        }) {
            self.lapse_all(&mut tx, user_id).await?;
        }
        if let Some(cert) = cert {
            sqlx::query("UPDATE devices SET cert = ? WHERE id = ? AND user_id = ?")
                .bind(serde_json::to_string(cert)?)
                .bind(&cert.device)
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }
        keylog::log(&mut tx, log_size, logged).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Records that an app install with device id `id` logged in to
    /// `user_id`, with the device token it stays logged in with, if any.
    /// Returns false if the id belongs to another account, or, unless
    /// `take_over` (a login with the password or a one-time link), to
    /// another device token of the same account: a device's saved login
    /// must not let it claim another device's id, and then forget that
    /// device's certificate.
    pub async fn register_device(
        &self,
        id: &str,
        user_id: i64,
        token_id: Option<i64>,
        take_over: bool,
    ) -> anyhow::Result<bool> {
        let done = sqlx::query(
            "INSERT INTO devices (id, user_id, token_id) VALUES (?, ?, ?)
             ON CONFLICT (id) DO UPDATE SET last_seen = unixepoch(),
                    token_id = COALESCE(excluded.token_id, devices.token_id)
              WHERE devices.user_id = excluded.user_id
                AND (? OR devices.token_id IS NULL OR devices.token_id IS excluded.token_id)",
        )
        .bind(id)
        .bind(user_id)
        .bind(token_id)
        .bind(take_over)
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

    /// The account's own signed list of its devices, as it sent it.
    pub async fn device_list(&self, user_id: i64) -> anyhow::Result<Option<SignedDeviceList>> {
        let json: Option<String> = sqlx::query_scalar("SELECT device_list FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
            .flatten();
        Ok(json.and_then(|j| serde_json::from_str(&j).ok()))
    }

    /// Keeps the account's signed list of its devices, if `version` is
    /// newer than the one kept. False if it is not: an old list is never
    /// put back. The caller has checked the signature. `logged` goes into
    /// the key log, from its place `log_size`, in the same transaction
    /// ([`crate::keylog`]).
    pub async fn set_device_list(
        &self,
        user_id: i64,
        version: u64,
        list: &SignedDeviceList,
        log_size: u64,
        logged: &[Vec<u8>],
    ) -> anyhow::Result<bool> {
        let Ok(version) = i64::try_from(version) else {
            return Ok(false);
        };
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query(
            "UPDATE users SET device_list = ?, device_list_version = ? \
              WHERE id = ? AND device_list_version < ?",
        )
        .bind(serde_json::to_string(list)?)
        .bind(version)
        .bind(user_id)
        .bind(version)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        groups::directory_changed(&mut tx, user_id, version, list, &self.permits).await?;
        keylog::log(&mut tx, log_size, logged).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// The directory: an account in use, by name, with its published keys,
    /// its devices' certificates and its own signed list of its devices.
    /// `None` for no such account, or one disabled, suspended or waiting.
    pub async fn directory(&self, name: &str) -> anyhow::Result<Option<DirectoryEntry>> {
        let row = sqlx::query("SELECT id, username, identity, device_list, profile, bot FROM users WHERE name_key = ? AND disabled = 0 AND suspended_until <= unixepoch() AND pending = 0")
            .bind(hermod_proto::user_key(name))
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
        Ok(Some(DirectoryEntry {
            name: row.get("username"),
            identity,
            devices,
            device_list: row
                .get::<Option<String>, _>("device_list")
                .and_then(|j| serde_json::from_str(&j).ok()),
            profile: row.get("profile"),
            bot: row.get("bot"),
        }))
    }

    /// Keeps an account's sealed profile as it came, replacing the last.
    /// The server cannot open it; the caller checked its size.
    pub async fn set_profile(&self, user_id: i64, data: &[u8]) -> anyhow::Result<()> {
        sqlx::query("UPDATE users SET profile = ? WHERE id = ?")
            .bind(data)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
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

    /// The account's sealed read marks and their version, 0 with none.
    pub async fn marks(&self, user_id: i64) -> anyhow::Result<(u64, Option<Vec<u8>>)> {
        let row = sqlx::query("SELECT version, data FROM read_marks WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map_or((0, None), |r| {
            (r.get::<i64, _>("version") as u64, Some(r.get("data")))
        }))
    }

    /// Saves read marks made from version `base`. If another device saved
    /// since, nothing changes and the current marks come back as the
    /// error, as for the vault.
    pub async fn put_marks(
        &self,
        user_id: i64,
        base: u64,
        data: &[u8],
    ) -> anyhow::Result<Result<u64, (u64, Option<Vec<u8>>)>> {
        let done = if base == 0 {
            sqlx::query(
                "INSERT OR IGNORE INTO read_marks (user_id, version, data, at)
                 VALUES (?, 1, ?, unixepoch())",
            )
            .bind(user_id)
            .bind(data)
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query(
                "UPDATE read_marks SET version = version + 1, data = ?, at = unixepoch()
                 WHERE user_id = ? AND version = ?",
            )
            .bind(data)
            .bind(user_id)
            .bind(base as i64)
            .execute(&self.pool)
            .await?
        };
        if done.rows_affected() == 1 {
            return Ok(Ok(base + 1));
        }
        Ok(Err(self.marks(user_id).await?))
    }

    /// Keeps `user_id`'s newest read receipt in `room`, in place of the
    /// one before. Nothing for a room this server does not have.
    pub async fn put_seen(
        &self,
        room: &str,
        user_id: i64,
        at: i64,
        epoch: u64,
        data: &[u8],
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        if groups::permits::blocked(&mut tx, room, epoch).await? {
            return Ok(false);
        }
        let result = sqlx::query(
            "INSERT INTO read_receipts (room_id, user_id, epoch, data, at)
             SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM rooms WHERE id = ?)
             ON CONFLICT (room_id, user_id)
             DO UPDATE SET epoch = excluded.epoch, data = excluded.data, at = excluded.at",
        )
        .bind(room)
        .bind(user_id)
        .bind(epoch as i64)
        .bind(data)
        .bind(at)
        .bind(room)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() == 1)
    }

    /// The read receipts kept in `room` but `user_id`'s: when each came,
    /// its epoch and its sealed data.
    pub async fn seen(&self, room: &str, user_id: i64) -> anyhow::Result<Vec<(i64, u64, Vec<u8>)>> {
        let rows = sqlx::query(
            "SELECT at, epoch, data FROM read_receipts
             WHERE room_id = ? AND user_id != ? ORDER BY at",
        )
        .bind(room)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get("at"), r.get::<i64, _>("epoch") as u64, r.get("data")))
            .collect())
    }

    /// What another server is told of an account: as
    /// [`Db::directory`], but nothing of an account that is local to
    /// this server, with the same work done as for a name no account
    /// has.
    pub async fn directory_for_remote(&self, name: &str) -> anyhow::Result<Option<DirectoryEntry>> {
        let local: Option<i64> =
            sqlx::query_scalar("SELECT local_only FROM users WHERE name_key = ?")
                .bind(hermod_proto::user_key(name))
                .fetch_optional(&self.pool)
                .await?;
        if local.is_some_and(|l| l != 0) {
            // A name nobody can have: the lookup runs and finds nothing.
            return self.directory("").await;
        }
        self.directory(name).await
    }

    /// The account whose inbox takes notes for `name` from another
    /// server: as [`Db::inbox_owner`], but none for an account that is
    /// local to this server.
    pub async fn remote_inbox_owner(&self, name: &str) -> anyhow::Result<Option<i64>> {
        let Some(owner) = self.inbox_owner(name).await? else {
            return Ok(None);
        };
        Ok((!self.is_local_account(owner).await?).then_some(owner))
    }

    /// The account in use called `name`, whose inbox notes for that name
    /// go to.
    pub async fn inbox_owner(&self, name: &str) -> anyhow::Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM users WHERE name_key = ? AND disabled = 0 AND suspended_until <= unixepoch() AND pending = 0",
        )
        .bind(hermod_proto::user_key(name))
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Leaves a sealed note in the inbox of account `user_id`; `origin` is
    /// the domain of the server it came from, for a note from another
    /// server. `None` if the inbox is full.
    pub async fn deliver_to(
        &self,
        user_id: i64,
        data: &[u8],
        origin: Option<&str>,
    ) -> anyhow::Result<Option<InboxItem>> {
        // Checking the count and adding in one statement, so the cap holds
        // even with deliveries racing.
        let done = sqlx::query(
            "INSERT INTO inbox (user_id, data, origin) SELECT ?, ?, ?
             WHERE (SELECT COUNT(*) FROM inbox WHERE user_id = ?) < ?",
        )
        .bind(user_id)
        .bind(data)
        .bind(origin)
        .bind(user_id)
        .bind(MAX_INBOX as i64)
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(None);
        }
        Ok(Some(InboxItem {
            id: done.last_insert_rowid(),
            data: data.to_vec(),
        }))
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
    /// Names are compared as [`hermod_proto::channel_key`] does: the
    /// room a name gives says which channel it is.
    ///
    /// `reach` asks for a channel that lives on this server only, or
    /// for one that other servers can reach; without it either is
    /// found, and there is at most one, since a server has one public
    /// channel of a name.
    pub async fn find_channel(
        &self,
        name: &str,
        domain: &str,
        reach: Option<Reach>,
    ) -> anyhow::Result<Option<(String, Reach)>> {
        for kind in [Reach::Local, Reach::Federated] {
            if reach.is_some_and(|asked| asked != kind) {
                continue;
            }
            let found: Option<String> = sqlx::query_scalar(
                "SELECT name FROM channels WHERE name IS NOT NULL AND room_id = ? AND id NOT IN (SELECT channel FROM channel_controls WHERE delisted)",
            )
            .bind(hermod_proto::channel_room_id(name, domain, kind))
            .fetch_optional(&self.pool)
            .await?;
            if let Some(found) = found {
                return Ok(Some((found, kind)));
            }
        }
        Ok(None)
    }

    /// Whether `room` is closed to the accounts of other servers: the
    /// room of a channel that lives on this server only, or one such a
    /// channel moved away from.
    pub async fn room_is_local(&self, room: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channels WHERE room_id = ?1 AND local != 0)
                 OR EXISTS (SELECT 1 FROM moved_rooms WHERE room = ?1 AND local != 0)",
        )
        .bind(room)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Whether `room` is not there for the accounts of other servers:
    /// one that is closed to them ([`Db::room_is_local`]), or one this
    /// server has nothing of. Each part is looked up whatever the
    /// others say, and none reads more than whether a row is there, so
    /// the answer takes as long for a channel on this server only as
    /// for a room that does not exist.
    pub async fn hidden_from_other_servers(&self, room: &str) -> anyhow::Result<bool> {
        let (local, moved_local, group, channel, moved): (bool, bool, bool, bool, bool) =
            sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM channels WHERE room_id = ?1 AND local != 0),
                        EXISTS (SELECT 1 FROM moved_rooms WHERE room = ?1 AND local != 0),
                        EXISTS (SELECT 1 FROM rooms WHERE id = ?1),
                        EXISTS (SELECT 1 FROM channels WHERE room_id = ?1),
                        EXISTS (SELECT 1 FROM moved_rooms WHERE room = ?1)",
            )
            .bind(room)
            .fetch_one(&self.pool)
            .await?;
        Ok(local | moved_local | !(group | channel | moved))
    }

    /// The address of the channel in `room`, called `name`, as it is
    /// shown: `&General` for one that lives on this server only,
    /// `#General@example.org` for one that other servers can reach.
    pub async fn shown_address(
        &self,
        room: &str,
        name: &str,
        domain: &str,
    ) -> anyhow::Result<String> {
        Ok(if self.channel_is_local(room).await? {
            hermod_proto::local_channel_address(name)
        } else {
            hermod_proto::channel_address(name, domain)
        })
    }

    /// Whether the channel in `room` lives on this server only. False
    /// for a room that is no channel's.
    pub async fn channel_is_local(&self, room: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channels WHERE room_id = ? AND local != 0)",
        )
        .bind(room)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Recompute unused, unsigned directory entries under `domain`.
    /// Changing the room of a signed channel needs an authorized move.
    pub async fn rehome_channel_rooms(&self, domain: &str) -> anyhow::Result<()> {
        // Invite-only channels have no name: their room is all there is.
        let rows = sqlx::query(
            "SELECT id, name, room_id, local FROM channels
                WHERE name IS NOT NULL AND state IS NULL
                AND NOT EXISTS (SELECT 1 FROM rooms WHERE id=channels.room_id)
                AND NOT EXISTS (SELECT 1 FROM pending_room_kinds WHERE room=channels.room_id)",
        )
        .fetch_all(&self.pool)
        .await?;
        for row in rows {
            let room = hermod_proto::channel_room_id(
                &row.get::<String, _>("name"),
                domain,
                reach_of(row.get::<i64, _>("local") != 0),
            );
            if row.get::<String, _>("room_id") != room {
                sqlx::query("UPDATE channels SET room_id = ? WHERE id = ?")
                    .bind(room)
                    .bind(row.get::<i64, _>("id"))
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    /// Puts a channel in the directory. A name that looks like another
    /// public or listed channel's is refused ([`looks_like`]).
    /// `Ok(Some(..))` if it is new,
    /// `Ok(None)` if the name was taken, `Err` if it is no good, blocked
    /// ([`Db::block_name`]), or `by` has made as many as it may. `by` is
    /// None for the server's own commands, which have no limit.
    ///
    /// `reach` says whether it lives on this server only. The name is
    /// taken by a public channel of either reach, however it is spelled.
    pub async fn create_channel(
        &self,
        name: &str,
        domain: &str,
        state: Option<&ChannelState>,
        by: Option<Maker>,
        reach: Reach,
    ) -> anyhow::Result<Result<Option<NewChannel>, String>> {
        let name = match check_channel_name(name) {
            Ok(name) => name,
            Err(e) => return Ok(Err(e)),
        };
        let room = hermod_proto::channel_room_id(&name, domain, reach);
        let [local_room, open_room] = name_rooms(&name, domain);
        let mut tx = self.begin_write().await?;
        let blocked = Self::name_blocked(&mut tx, &name).await?;
        if blocked {
            return Ok(Err(BLOCKED_NAME.into()));
        }
        let mut took_over = false;
        // A channel that had the name moved away lately. Made invite-only,
        // its old room keeps the name, to tell members who were away where
        // it went. Renamed to another public name, it does not: members
        // who were away still have the old room, but the name is free, or
        // renames could hold any number of names (see `move_channel`).
        let holds: Option<bool> =
            sqlx::query_scalar("SELECT holds_name FROM moved_rooms WHERE room = ?")
                .bind(&room)
                .fetch_optional(&mut *tx)
                .await?;
        match holds {
            Some(true) => {
                return Ok(Err(format!(
                    "A channel with that name was made invite-only recently. The name is free again {} days after that.",
                    hermod_proto::MOVED_ROOM_DAYS
                )));
            }
            Some(false) => {
                forget_room(&mut tx, &room).await?;
                took_over = true;
            }
            None => {}
        }
        // The two reaches and any public listing share one name.
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM channels
                             WHERE room_id IN (?1, ?2))
                 OR EXISTS (SELECT 1 FROM rooms WHERE id = ?3)
                 OR EXISTS (SELECT 1 FROM channel_listings WHERE name_room = ?1)",
        )
        .bind(&local_room)
        .bind(&open_room)
        .bind(&room)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Ok(Ok(None));
        }
        if let Some(other) = looks_like(&mut tx, &name, "").await? {
            return Ok(Err(looks_too_much_like(&other)));
        }
        if let Some(maker) = by
            && let Err(e) = count_channel(&mut tx, maker, false).await?
        {
            return Ok(Err(e));
        }
        let done = sqlx::query(
            "INSERT OR IGNORE INTO channels (name, state, room_id, created_by, local, skeleton)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&name)
        .bind(state.map(|s| serde_json::to_string(&s)).transpose()?)
        .bind(&room)
        .bind(by.map(|m| m.user_id))
        .bind(reach == Reach::Local)
        .bind(hermod_proto::channel_skeleton(&name))
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(Ok(None));
        }
        authority::index(&mut tx, &room, domain).await?;
        if state.is_some() && !authority::verified(&mut tx, &room).await? {
            return Ok(Err(authority::REFUSED.into()));
        }
        tx.commit().await?;
        Ok(Ok(Some(NewChannel { name, took_over })))
    }

    /// Derives the private room from its authentication key and makes a channel with
    /// no name, never listed. `Ok(true)` if it is made, `Ok(false)` if the
    /// room is already in use (a conversation or a channel: nobody may
    /// take over a room others are in), `Err` if `by` has made as many
    /// channels as it may.
    pub async fn create_private_channel(
        &self,
        domain: &str,
        auth_key: &[u8],
        state: &ChannelState,
        by: Maker,
        reach: Reach,
    ) -> anyhow::Result<Result<bool, String>> {
        if auth_key.len() != 32 {
            return Ok(Err("Invalid conversation key.".into()));
        }
        let derived = hermod_proto::RoomKind::Private.id(auth_key);
        let room = derived.as_str();
        let state = serde_json::to_string(state)?;
        let mut tx = self.begin_write().await?;
        if let Err(e) = count_channel(&mut tx, by, true).await? {
            return Ok(Err(e));
        }
        // One statement, so a room made meanwhile cannot slip in between
        // checking and adding.
        let done = sqlx::query(
            "INSERT INTO channels (name, state, room_id, created_by, local)
             SELECT NULL, ?1, ?2, ?3, ?4
              WHERE NOT EXISTS (SELECT 1 FROM rooms WHERE id = ?2)
                AND NOT EXISTS (SELECT 1 FROM channels WHERE room_id = ?2)
                AND NOT EXISTS (SELECT 1 FROM moved_rooms WHERE room = ?2)",
        )
        .bind(state)
        .bind(room)
        .bind(by.user_id)
        .bind(reach == Reach::Local)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 0 {
            return Ok(Ok(false));
        }
        authority::index(&mut tx, room, domain).await?;
        if !authority::verified(&mut tx, room).await? {
            return Ok(Err(authority::REFUSED.into()));
        }
        tx.commit().await?;
        Ok(Ok(true))
    }

    /// Every listed channel's name: invite-only ones are not listed. Who
    /// is in them, the server does not know.
    pub async fn list_channels(&self) -> anyhow::Result<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT name FROM channels WHERE name IS NOT NULL ORDER BY name")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// How many invite-only channels there are: a count, nothing more.
    pub async fn count_private_channels(&self) -> anyhow::Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT COUNT(*) FROM channels WHERE name IS NULL")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// The channel whose room is `room`, if any: its name (none for an
    /// invite-only channel) and moderation.
    pub async fn channel_by_room(
        &self,
        room: &str,
    ) -> anyhow::Result<Option<(Option<String>, Option<ChannelState>)>> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query(
            "SELECT c.name,c.state,h.status,h.transition FROM channels c
            JOIN authority_heads h ON h.channel=c.id WHERE c.room_id = ?",
        )
        .bind(room)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        // Omitting unverified authority would bypass the signed bans.
        anyhow::ensure!(
            row.try_get::<&str, _>("status")? != "unknown",
            "Channel authority needs verification."
        );
        let state = if let Some(json) = row.try_get::<Option<&str>, _>("state")? {
            let state: ChannelState = serde_json::from_str(json)
                .map_err(|_| anyhow::anyhow!("Unreadable channel authority."))?;
            let proof = state.inheritance.as_ref().map(|p| p.digest());
            anyhow::ensure!(
                proof.as_ref().map(|p| p.0.as_slice())
                    == row.try_get::<Option<&[u8]>, _>("transition")?,
                "Missing ownership history."
            );
            Some(succession::restore(&mut tx, room, state).await?)
        } else {
            None
        };
        Ok(Some((row.try_get("name")?, state)))
    }
    /// Stores the moderation of the channel whose room is `room`.
    pub async fn set_channel_state(
        &self,
        domain: &str,
        room: &str,
        state: &ChannelState,
    ) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        anyhow::ensure!(
            authority::preserves(&mut tx, room, state).await?,
            authority::REFUSED
        );
        sqlx::query("UPDATE channels SET state = ? WHERE room_id = ?")
            .bind(serde_json::to_string(state)?)
            .bind(room)
            .execute(&mut *tx)
            .await?;
        authority::index(&mut tx, room, domain).await?;
        anyhow::ensure!(
            authority::verified(&mut tx, room).await?,
            authority::REFUSED
        );
        groups::channels::changed(&mut tx, room, &self.permits).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Takes a channel out of the directory, deletes its room's stored
    /// history and history settings, and ends its conversation (the
    /// room's group is reset). `domain` is the server's, to find the
    /// channel by the rooms its name has.
    pub async fn delete_channel(&self, name: &str, domain: &str) -> anyhow::Result<bool> {
        let [local_room, open_room] = name_rooms(name, domain);
        let mut tx = self.begin_write().await?;
        let found: Option<String> =
            sqlx::query_scalar("SELECT room_id FROM channels WHERE name IS NOT NULL AND (name = ? OR room_id IN (?, ?))")
                .bind(name.trim()).bind(&local_room).bind(&open_room).fetch_optional(&mut *tx).await?;
        let Some(room) = found else { return Ok(false) };
        let closed = Self::close_in(&mut tx, &room).await?.is_some();
        tx.commit().await?;
        Ok(closed)
    }

    // --- rooms ----------------------------------------------------------

    /// A room's auth key, epoch and latest sealed GroupInfo.
    /// The epoch room `id`'s group is in, if it has one.
    pub async fn room_epoch(&self, id: &str) -> anyhow::Result<Option<u64>> {
        let epoch: Option<i64> = sqlx::query_scalar("SELECT epoch FROM rooms WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(epoch.map(|e| e as u64))
    }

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

    /// A room's epoch with its sealed GroupInfo and ratchet tree for that
    /// epoch, read together so the two always match.
    pub async fn room_group(&self, id: &str) -> anyhow::Result<Option<(u64, Vec<u8>, Vec<u8>)>> {
        let row = sqlx::query("SELECT epoch, group_info, tree FROM rooms WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| {
            (
                r.get::<i64, _>("epoch") as u64,
                r.get("group_info"),
                r.get("tree"),
            )
        }))
    }

    /// A room's sealed commits from `from` on, oldest first, each with
    /// what its sender's account signed to join with a ticket, if it
    /// joined with one.
    pub async fn room_commits(&self, id: &str, from: u64) -> anyhow::Result<Vec<RoomCommit>> {
        let rows = sqlx::query(
            "SELECT epoch, data, accept FROM room_commits
              WHERE room_id = ? AND epoch >= ? ORDER BY epoch",
        )
        .bind(id)
        .bind(from as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| RoomCommit {
                epoch: r.get::<i64, _>("epoch") as u64,
                commit: r.get("data"),
                accept: r
                    .get::<Option<String>, _>("accept")
                    .and_then(|json| serde_json::from_str(&json).ok()),
            })
            .collect())
    }

    /// Starts a room at epoch 0, unless it exists: `Ok(true)` if it is
    /// new, `Ok(false)` if it was there, `Err` if account `by` has started
    /// as many today as it may. `by` is None where there is no limit.
    pub async fn create_room(
        &self,
        id: &str,
        auth_key: &[u8],
        group_info: &[u8],
        tree: &[u8],
        closable: bool,
        by: Option<i64>,
    ) -> anyhow::Result<Result<bool, String>> {
        let mut tx = self.begin_write().await?;
        // The name may have changed since Open. Recheck it under the
        // writer before publishing anything at a public address.
        if hermod_proto::RoomKind::Public.matches(auth_key, id)
            && (closable
                || !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM channels WHERE room_id=? AND name IS NOT NULL)",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?)
        {
            return Ok(Err("Open the public channel first.".into()));
        }
        let done = sqlx::query("INSERT OR IGNORE INTO rooms (id, auth_key, epoch, group_info, tree, closable) VALUES (?, ?, 0, ?, ?, ?)")
            .bind(id)
            .bind(auth_key)
            .bind(group_info)
            .bind(tree)
            .bind(closable)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Ok(Ok(false));
        }
        if let Some(user_id) = by
            && !count_room(&mut tx, user_id).await?
        {
            return Ok(Err(format!(
                "You have reached today's limit of {MAX_ROOMS_PER_DAY} new conversations. Try again tomorrow."
            )));
        }
        tx.commit().await?;
        Ok(Ok(true))
    }
}

async fn count_room(conn: &mut sqlx::SqliteConnection, user_id: i64) -> anyhow::Result<bool> {
    // A count for today, not which rooms.
    let counted = sqlx::query(
                "UPDATE users SET rooms_today = CASE WHEN rooms_day = unixepoch() / 86400 THEN rooms_today + 1 ELSE 1 END,
                        rooms_day = unixepoch() / 86400
                  WHERE id = ? AND (rooms_day != unixepoch() / 86400 OR rooms_today < ?)",
            )
            .bind(user_id)
            .bind(MAX_ROOMS_PER_DAY)
            .execute(conn)
            .await?;
    Ok(counted.rows_affected() == 1)
}

impl Db {
    /// Accepts a commit made in `epoch` if the room is still in it, and
    /// returns the new epoch. Only the first commit for an epoch gets in.
    /// `accept` is what the sender's account signed to join the channel
    /// with a ticket, kept with the commit for those who fetch it later.
    pub async fn commit_room(
        &self,
        id: &str,
        epoch: u64,
        commit: &[u8],
        group_info: &[u8],
        tree: &[u8],
        accept: Option<&hermod_proto::JoinAccept>,
    ) -> anyhow::Result<Option<u64>> {
        let accept = accept.map(serde_json::to_string).transpose()?;
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query(
            "UPDATE rooms SET epoch = epoch + 1, group_info = ?1, tree = ?2
              WHERE id = ?3 AND epoch = ?4 AND NOT EXISTS (SELECT 1 FROM moved_rooms WHERE room = ?3)
              AND NOT EXISTS (SELECT 1 FROM room_generations WHERE room = ?3)",
        )
        .bind(group_info)
        .bind(tree)
        .bind(id)
        .bind(epoch as i64)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Ok(None);
        }
        sqlx::query("INSERT INTO room_commits (room_id, epoch, data, accept) VALUES (?, ?, ?, ?)")
            .bind(id)
            .bind(epoch as i64)
            .bind(commit)
            .bind(accept)
            .execute(&mut *tx)
            .await?;
        // Older commits than a Fetch passes on are of no use to anyone, and
        // would otherwise pile up for a month.
        sqlx::query("DELETE FROM room_commits WHERE room_id = ? AND epoch < ?")
            .bind(id)
            .bind((epoch + 1).saturating_sub(MAX_FETCH_COMMITS) as i64)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(epoch + 1))
    }

    // --- welcome messages -----------------------------------------------

    /// A channel's stored copies of its welcome message, oldest first:
    /// the epoch each is sealed in, and the sealed bytes.
    pub async fn welcomes(&self, room: &str) -> anyhow::Result<Vec<(u64, Vec<u8>)>> {
        let rows: Vec<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT epoch, data FROM room_welcome WHERE room = ? ORDER BY id")
                .bind(room)
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(epoch, data)| (epoch as u64, data))
            .collect())
    }

    /// Keeps `data`, sealed in `epoch`, as a copy of the room's welcome
    /// message; copies sealed in an older epoch go. With `admin` (an
    /// admin's new message) it takes the place of every other copy.
    /// Otherwise it is one more, kept only if the room has fewer than
    /// [`MAX_WELCOME_COPIES`] and not the same bytes already. Whether it
    /// was kept.
    pub async fn add_welcome(
        &self,
        room: &str,
        epoch: u64,
        data: &[u8],
        admin: bool,
    ) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        if groups::permits::blocked(&mut tx, room, epoch).await? {
            return Ok(false);
        }
        sqlx::query("DELETE FROM room_welcome WHERE room = ? AND (epoch < ? OR ?)")
            .bind(room)
            .bind(epoch as i64)
            .bind(admin)
            .execute(&mut *tx)
            .await?;
        let done = sqlx::query(
            "INSERT INTO room_welcome (room, epoch, data) SELECT ?1, ?2, ?3
              WHERE (SELECT COUNT(*) FROM room_welcome WHERE room = ?1) < ?4
                AND NOT EXISTS (SELECT 1 FROM room_welcome WHERE room = ?1 AND data = ?3)",
        )
        .bind(room)
        .bind(epoch as i64)
        .bind(data)
        .bind(MAX_WELCOME_COPIES)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(done.rows_affected() > 0)
    }

    /// Forgets a room's welcome message.
    pub async fn delete_welcome(&self, room: &str) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM room_welcome WHERE room = ?")
            .bind(room)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Deletes a room that may be closed, with its commits, push watches
    /// and stored history. A room with history but no group (or one
    /// already gone) is closed all the same. False, with nothing deleted,
    /// if the room may not be closed or a channel moved away from it.
    pub async fn delete_room(&self, id: &str) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        let kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM rooms WHERE id=?1 AND closable=0)
            OR EXISTS (SELECT 1 FROM channels WHERE room_id=?1)
            OR EXISTS (SELECT 1 FROM moved_rooms WHERE room=?1)",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if kept {
            return Ok(false);
        }
        let existed: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?)")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        generations::end(&mut tx, id).await?;
        if existed {
            across::finish_followers(&mut tx, id).await?;
        }
        tx.commit().await?;
        Ok(existed)
    }

    // --- moved channels -------------------------------------------------

    /// Where the channel that was in `room` went, if it moved: the new
    /// room, the epoch its note is sealed in, and the sealed note.
    #[allow(clippy::type_complexity)]
    pub async fn moved_room(
        &self,
        room: &str,
    ) -> anyhow::Result<Option<(String, u64, Vec<u8>, u64, Vec<u8>)>> {
        let row: Option<(String, i64, Vec<u8>, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT new_room, epoch, data, version, signature FROM moved_rooms WHERE room = ?",
        )
        .bind(room)
        .fetch_optional(&self.pool)
        .await?;
        Ok(
            row.map(|(new_room, epoch, data, v, sig)| {
                (new_room, epoch as u64, data, v as u64, sig)
            }),
        )
    }

    /// Moves the channel in `m.room` to `m.new_room`, in one transaction:
    /// the channel takes the new room, name (none for invite-only) and
    /// state, and the old room is kept only to say where it went, with its
    /// stored history, welcome message and push watches gone. `Ok(Err)`
    /// says why not. `Ok(Ok(true))` means a public redirect was released
    /// and whoever has it open must open it again.
    ///
    /// Whether the old room keeps its name from being taken: only when a
    /// public channel is made invite-only. Members who were away open the
    /// name's room, and must find the note there saying where the channel
    /// went, not a stranger's channel with the name. A rename from one
    /// public name to another does not hold the old name: anyone may make a
    /// channel with it, which forgets the note (members still in the old
    /// room are told it closed). Otherwise one admin could hold a name per
    /// rename. A move from one invite-only room to another, as when shutting
    /// out someone banned, has no name to hold.
    ///
    /// Moves to or from a public name are counted, at most
    /// [`MAX_NAME_MOVES`] per channel in [`NAME_MOVE_DAYS`], so names
    /// cannot be churned through by moving back and forth. Moves between
    /// invite-only rooms are not, so banning is never held up.
    pub async fn move_channel(&self, m: &ChannelMove<'_>) -> anyhow::Result<Result<bool, String>> {
        let mut tx = self.begin_write().await?;
        let old_name: Option<Option<String>> =
            sqlx::query_scalar("SELECT name FROM channels WHERE room_id = ?")
                .bind(m.room)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(old_name) = old_name else {
            return Ok(Err("That is not a channel.".into()));
        };
        let mut took_over = false;
        let holds: Option<bool> =
            sqlx::query_scalar("SELECT holds_name FROM moved_rooms WHERE room = ?")
                .bind(m.new_room)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(holds) = holds {
            // Only a channel going public may take a room a channel moved
            // away from: its own, back to its name, or one whose name is
            // not held. Another channel's held name stays held until it is
            // forgotten.
            let own = moved_from(&mut tx, m.room)
                .await?
                .iter()
                .any(|r| r == m.new_room);
            if m.name.is_none() || (holds && !own) {
                return Ok(Err(if m.name.is_some() {
                    format!(
                        "A channel with that name was made invite-only recently. The name is free again {} days after that.",
                        hermod_proto::MOVED_ROOM_DAYS
                    )
                } else {
                    "That conversation already exists.".into()
                }));
            }
            forget_room(&mut tx, m.new_room).await?;
            took_over = true;
        }
        let used: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM rooms WHERE id = ?1)
                 OR EXISTS (SELECT 1 FROM channels WHERE room_id = ?1)",
        )
        .bind(m.new_room)
        .fetch_one(&mut *tx)
        .await?;
        if used {
            return Ok(Err("That conversation already exists.".into()));
        }
        if let Some(name) = m.name {
            if Self::name_blocked(&mut tx, name).await? {
                return Ok(Err(BLOCKED_NAME.into()));
            }
            // A public channel of the name, or another channel that is
            // on the public list by it.
            // The name is taken across both reaches and spellings.
            // A private room never occupies either public address.
            let [local_room, open_room] = name_rooms(name, m.domain);
            let taken: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM channels
                                 WHERE name IS NOT NULL
                                   AND (name = ?1 OR room_id IN (?3, ?4)) AND room_id IS NOT ?2)
                     OR EXISTS (SELECT 1 FROM channel_listings
                                 WHERE name_room = ?3 AND room != ?2)",
            )
            .bind(name)
            .bind(m.room)
            .bind(&local_room)
            .bind(&open_room)
            .fetch_one(&mut *tx)
            .await?;
            if taken {
                return Ok(Err("A channel with that name already exists.".into()));
            }
            // Or one whose name looks like it. The channel's own name,
            // and its own place on the public list, do not count.
            if let Some(other) = looks_like(&mut tx, name, m.room).await? {
                return Ok(Err(looks_too_much_like(&other)));
            }
        }
        if old_name.is_some() != m.name.is_some() {
            // Made invite-only or made public, it counts with its maker's
            // channels of that kind from now on, or making one of the
            // other kind first would be a way around the limit.
            let private = m.name.is_none();
            let maker: Option<(i64, i64)> = sqlx::query_as(
                "SELECT u.id, (u.admin OR u.owner OR u.moderator) FROM channels c
                   JOIN users u ON u.id = c.created_by WHERE c.room_id = ?",
            )
            .bind(m.room)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((maker, 0)) = maker {
                let most = if private {
                    private_pool(&mut tx, maker, m.private_per_account).await?
                } else {
                    m.per_account
                };
                let has = channels_of(&mut tx, maker, private).await?;
                if most > 0 && has >= i64::from(most) {
                    let kind = if private { "invite-only" } else { "public" };
                    return Ok(Err(format!(
                        "The account that made this channel has {has} {kind} channels, the most this server allows one account. Deleting one frees a slot."
                    )));
                }
            }
        }
        if old_name.is_some() || m.name.is_some() {
            // A fixed window from the first counted move: the count starts
            // again once it is over.
            let counted = sqlx::query(
                "UPDATE channels SET
                    moves_made = CASE WHEN moves_since > unixepoch() - ?2 THEN moves_made + 1 ELSE 1 END,
                    moves_since = CASE WHEN moves_since > unixepoch() - ?2 THEN moves_since ELSE unixepoch() END
                  WHERE room_id = ?1 AND (moves_since <= unixepoch() - ?2 OR moves_made < ?3)",
            )
            .bind(m.room)
            .bind(NAME_MOVE_DAYS * 86400)
            .bind(MAX_NAME_MOVES)
            .execute(&mut *tx)
            .await?;
            if counted.rows_affected() == 0 {
                return Ok(Err(format!(
                    "This channel has been made public or invite-only, or given a new key while public, {MAX_NAME_MOVES} times in {NAME_MOVE_DAYS} days, the most allowed. Try again later."
                )));
            }
        }
        // One statement, so a commit cannot slip in between checking the
        // epoch and keeping the note sealed in it.
        let kept = sqlx::query(
            "INSERT INTO moved_rooms (room, new_room, epoch, data, moved_at, holds_name, version, signature, local)
             SELECT ?1, ?2, ?3, ?4, unixepoch(), ?5, ?6, ?7,
                    (SELECT local FROM channels WHERE room_id = ?1)
              WHERE EXISTS (SELECT 1 FROM rooms WHERE id = ?1 AND epoch = ?3)",
        )
        .bind(m.room)
        .bind(m.new_room)
        .bind(m.epoch as i64)
        .bind(m.data)
        .bind(old_name.is_some() && m.name.is_none())
        .bind(m.version as i64)
        .bind(m.signature)
        .execute(&mut *tx)
        .await?;
        if kept.rows_affected() == 0 {
            return Ok(Err(
                "This conversation changed while you were sending. Try again.".into(),
            ));
        }
        if !authority::preserves(&mut tx, m.room, m.state).await? {
            return Ok(Err(authority::REFUSED.into()));
        }
        retirements::remember(&mut tx, m.room, false).await?;
        // Opened to other servers, it stays open.
        sqlx::query(
            "UPDATE channels SET room_id = ?, name = ?, skeleton = ?, state = ?,
                    local = CASE WHEN ? THEN 0 ELSE local END
              WHERE room_id = ?",
        )
        .bind(m.new_room)
        .bind(m.name)
        .bind(m.name.map(hermod_proto::channel_skeleton))
        .bind(serde_json::to_string(m.state)?)
        .bind(m.open)
        .bind(m.room)
        .execute(&mut *tx)
        .await?;
        // The join tickets of the room it leaves let nobody into the
        // new one.
        sqlx::query("DELETE FROM join_tickets WHERE room = ?")
            .bind(m.room)
            .execute(&mut *tx)
            .await?;
        // Its place on the public list and the requests to join it go
        // along to another invite-only room. Made public, it is on the
        // list as any public channel is, and nobody asks to join.
        let listing: [&str; 2] = if m.name.is_some() {
            [
                "DELETE FROM channel_listings WHERE room = ?2 AND ?1 = ?1",
                "DELETE FROM join_requests WHERE room = ?2 AND ?1 = ?1",
            ]
        } else {
            [
                "UPDATE channel_listings SET room = ?1 WHERE room = ?2",
                "UPDATE join_requests SET room = ?1 WHERE room = ?2",
            ]
        };
        for sql in listing {
            sqlx::query(sql)
                .bind(m.new_room)
                .bind(m.room)
                .execute(&mut *tx)
                .await?;
        }
        // Its members and the servers its
        // operator takes people from go along.
        for sql in [
            "UPDATE channel_members SET room = ?1 WHERE room = ?2",
            "UPDATE channel_servers SET room = ?1 WHERE room = ?2",
        ] {
            sqlx::query(sql)
                .bind(m.new_room)
                .bind(m.room)
                .execute(&mut *tx)
                .await?;
        }
        // The keys are new: the room it leaves is due no fresh ones, and
        // the new room counts as given them now.
        sqlx::query("DELETE FROM room_refreshes WHERE room IN (?1, ?2)")
            .bind(m.new_room)
            .bind(m.room)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO room_refreshes (room, said, refreshed_at) VALUES (?, 0, ?)")
            .bind(m.new_room)
            .bind(crate::history::now())
            .execute(&mut *tx)
            .await?;
        // The channel's history does not move with it, and the welcome
        // message is sealed with the old room's keys.
        for sql in [
            "DELETE FROM room_items WHERE room = ?",
            "DELETE FROM room_retention WHERE room = ?",
            "DELETE FROM room_welcome WHERE room = ?",
            "DELETE FROM room_watches WHERE room_id = ?",
        ] {
            sqlx::query(sql).bind(m.room).execute(&mut *tx).await?;
        }
        sqlx::query("UPDATE room_generations SET phase='moved',revision=revision+1 WHERE room=?")
            .bind(m.room)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM group_uploads WHERE room=?")
            .bind(m.room)
            .execute(&mut *tx)
            .await?;
        authority::index(&mut tx, m.new_room, m.domain).await?;
        if !authority::verified(&mut tx, m.new_room).await? {
            return Ok(Err(authority::REFUSED.into()));
        }
        tx.commit().await?;
        Ok(Ok(took_over))
    }

    /// Forgets the rooms channels moved away from before `before` (a Unix
    /// time): their groups, commits and notes. Returns how many.
    pub async fn sweep_moved_rooms(&self, before: i64) -> anyhow::Result<usize> {
        let mut tx = self.begin_write().await?;
        let rooms: Vec<String> =
            sqlx::query_scalar("SELECT room FROM moved_rooms WHERE moved_at < ?")
                .bind(before)
                .fetch_all(&mut *tx)
                .await?;
        for room in &rooms {
            forget_room(&mut tx, room).await?;
        }
        tx.commit().await?;
        Ok(rooms.len())
    }

    // --- room push watches ----------------------------------------------

    pub async fn watch(
        &self,
        room: &str,
        watch: &str,
        endpoint: &str,
        p256dh: &[u8],
        auth: &[u8],
    ) -> anyhow::Result<bool> {
        // Only for a room that exists, and a few per room: a watch costs a
        // push for every talk turn.
        let done = sqlx::query(
            "INSERT INTO room_watches (room_id, watch, endpoint, p256dh, auth, refreshed_at)
             SELECT ?1, ?2, ?3, ?4, ?5, unixepoch()
             WHERE EXISTS (SELECT 1 FROM rooms WHERE id = ?1)
               AND ((SELECT COUNT(*) FROM room_watches WHERE room_id = ?1) < ?6
                    OR EXISTS (SELECT 1 FROM room_watches WHERE room_id = ?1 AND watch = ?2))
             ON CONFLICT (room_id, watch) DO UPDATE SET endpoint = excluded.endpoint, p256dh = excluded.p256dh, auth = excluded.auth,
                    refreshed_at = excluded.refreshed_at",
        )
        .bind(room)
        .bind(watch)
        .bind(endpoint)
        .bind(p256dh)
        .bind(auth)
        .bind(MAX_WATCHES_PER_ROOM)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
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
    /// no device token keeps, unread inbox items after a month, and push
    /// watches not set again for [`WATCH_DAYS`].
    pub async fn sweep(&self) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM room_watches WHERE refreshed_at < unixepoch() - ? * 86400")
            .bind(WATCH_DAYS)
            .execute(&self.pool)
            .await?;
        for sql in [
            "DELETE FROM deletion_results WHERE expires<=unixepoch()",
            "DELETE FROM owner_end_receipts WHERE expires<=unixepoch()",
            "DELETE FROM deletion_plans WHERE touched<=unixepoch()-30*86400",
            // A moved room's are kept as long as it is: members who were
            // away need them to read where the channel went.
            "DELETE FROM room_commits WHERE created_at < unixepoch() - 30 * 86400
               AND room_id NOT IN (SELECT room FROM moved_rooms)",
            "DELETE FROM devices WHERE token_id IS NULL AND last_seen < unixepoch() - 90 * 86400",
            "DELETE FROM inbox WHERE created_at < unixepoch() - 30 * 86400",
            // Members are counted only while they come. Those of an
            // invite-only channel are kept longer: they open it again
            // without a join ticket.
            &format!(
                "DELETE FROM channel_members WHERE last_open < unixepoch() - {} * 86400
                   AND room NOT IN (SELECT room_id FROM channels
                                     WHERE name IS NULL AND room_id IS NOT NULL)",
                hermod_proto::ACTIVE_MEMBER_DAYS
            ),
            &format!(
                "DELETE FROM channel_members WHERE last_open < unixepoch() - {} * 86400",
                hermod_proto::JOINED_MEMBER_DAYS
            ),
            // A room another server hosts is filed under its name and
            // the hub's (`across::hub_key`).
            "DELETE FROM room_watches WHERE room_id NOT IN (SELECT id FROM rooms)
               AND room_id NOT IN (SELECT room || '@' || hub FROM hub_rooms)",
            "DELETE FROM oauth_codes WHERE expires_at <= unixepoch()",
            // Apps registered a month ago that nobody logged in with.
            "DELETE FROM oauth_clients WHERE created_at < unixepoch() - 30 * 86400
               AND id NOT IN (SELECT client_id FROM tokens WHERE client_id IS NOT NULL)",
        ] {
            sqlx::query(sql).execute(&self.pool).await?;
        }
        let days = hermod_proto::MOVED_ROOM_DAYS as i64;
        self.sweep_moved_rooms(crate::history::now() - days * 86400)
            .await?;
        if crate::clock::may_delete_by_time() {
            self.retire_unopened(crate::history::now()).await?;
            sqlx::query("DELETE FROM signed_standing WHERE issued<? AND
                NOT EXISTS(SELECT 1 FROM account_freezes f WHERE f.event=signed_standing.event)
                AND NOT EXISTS(SELECT 1 FROM account_lifetimes a WHERE a.incarnation=signed_standing.lifetime AND a.standing_sequence=signed_standing.sequence)")
                .bind(crate::history::now()-30*86400).execute(&self.pool).await?;
            sqlx::query("DELETE FROM adoption_lifetimes WHERE NOT EXISTS(SELECT 1 FROM room_generations WHERE phase='awaiting')")
                .execute(&self.pool).await?;
            // A verified open can hold an old group beyond the ordinary
            // replay window. Keep only the evidence it may still need.
            sqlx::query("DELETE FROM closed_lifetimes WHERE issued<? AND
                NOT EXISTS(SELECT 1 FROM group_admissions g WHERE g.lifetime=closed_lifetimes.lifetime)
                AND (NOT historical OR NOT EXISTS(SELECT 1 FROM room_generations WHERE phase='awaiting'))")
                .bind(crate::history::now()-30*86400).execute(&self.pool).await?;
            sqlx::query("DELETE FROM account_places WHERE guest_until<=?")
                .bind(crate::history::now())
                .execute(&self.pool)
                .await?;
            sqlx::query("DELETE FROM member_notices WHERE expires<=?")
                .bind(crate::history::now())
                .execute(&self.pool)
                .await?;
            sqlx::query("DELETE FROM channel_designations WHERE acceptance IS NULL AND expires<=?")
                .bind(crate::history::now())
                .execute(&self.pool)
                .await?;
        }
        self.sweep_tickets().await?;
        self.sweep_join_requests().await?;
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

/// The OPAQUE credential identifier of account `name`: its comparison key
/// (PRECIS, as the `name_key` column), so every spelling that finds the
/// account also reaches its password record.
pub(crate) fn opaque_credential(name: &str) -> Vec<u8> {
    hermod_opaque::credential_id(&hermod_proto::user_key(name))
}

/// A name for a new account, checked against the account name rules
/// (`hermod_proto::validate_name`, which also gives its stored form) and
/// the names kept for the server itself. Every way of making an account
/// goes through this.
pub fn check_username(raw: &str) -> Result<String, AuthError> {
    let username = hermod_proto::validate_username(raw).map_err(AuthError::Invalid)?;
    // Echo, and a name that reads as Echo: it would show up in a
    // search for people as the test contact every server has. And the
    // names that read as the server or its staff speaking.
    let like = hermod_proto::account_skeleton;
    if hermod_proto::is_echo(&username)
        || like(&username) == like(hermod_proto::ECHO)
        || hermod_proto::reserved_name(&username, false)
    {
        return Err(AuthError::Invalid(reserved(&username)));
    }
    Ok(username)
}

/// What a person is told of a name nobody may take.
fn reserved(name: &str) -> String {
    format!("The name {name} is reserved. Choose another name.")
}

/// A name for a new channel, or one a channel takes on the public
/// list or in a move, checked against the channel name rules
/// ([`hermod_proto::validate_channel_name`], which also gives its
/// stored form) and the names nobody may take
/// ([`hermod_proto::reserved_name`]). The error is what the person
/// is told.
pub fn check_channel_name(raw: &str) -> Result<String, String> {
    let name = hermod_proto::validate_channel_name(raw)
        .map_err(|e| format!("Invalid channel name: {e}."))?;
    if hermod_proto::reserved_name(&name, true) {
        return Err(reserved(&name));
    }
    Ok(name)
}

/// Database connections, unless the config says otherwise.
pub const DATABASE_CONNECTIONS: u32 = 8;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_names_and_a_leading_dash_are_refused_with_a_clear_message() {
        for taken in ["Admin", "ROOT", "Herm0d", "hermod", "R00T", "Mod"] {
            match check_username(taken) {
                Err(AuthError::Invalid(why)) => assert_eq!(
                    why,
                    format!("The name {taken} is reserved. Choose another name.")
                ),
                other => panic!("{taken}: {other:?}"),
            }
            assert_eq!(
                check_channel_name(taken),
                Err(format!(
                    "The name {taken} is reserved. Choose another name."
                ))
            );
        }
        assert!(
            matches!(check_username("-kim"), Err(AuthError::Invalid(why)) if why.contains("cannot start with -"))
        );
        assert_eq!(
            check_channel_name("-General"),
            Err("Invalid channel name: name cannot start with -.".into())
        );
        assert_eq!(check_username("Admins").unwrap(), "Admins");
        assert_eq!(check_channel_name("Server room").unwrap(), "Server room");
    }

    #[test]
    fn echo_and_what_looks_like_it_are_no_names_for_an_account() {
        // The second has a zero, the third a Cyrillic es.
        for taken in ["Echo", "echo", "ECHO", "Ech0", "E\u{441}ho"] {
            assert!(
                matches!(check_username(taken), Err(AuthError::Invalid(why)) if why.contains("reserved")),
                "{taken}"
            );
        }
        for free in ["Echoes", "Kim", "Ecko"] {
            assert_eq!(check_username(free).unwrap(), free);
        }
    }

    fn new_channel_state(tag: u8) -> ChannelState {
        use hermod_proto::moderation::{Admin, Level, NextRoster};
        let secret = hermod_e2ee::AccountSecret::from_bytes([1; 32]);
        let room = format!("source-{tag}");
        let roster = NextRoster::first(&room).roster(vec![Admin {
            address: "kim@example.org".into(),
            key: secret.identity_key(),
            level: Level::Owner,
        }]);
        ChannelState::start(&room, secret.sign_roster(&roster)).unwrap()
    }

    async fn local_owner(db: &Db) {
        let kim = match db.find_user("Kim").await.unwrap() {
            Some(kim) => kim,
            None => db.create_user("Kim", "kim password").await.unwrap(),
        };
        db.set_identity(
            kim.id,
            &hermod_e2ee::AccountSecret::from_bytes([1; 32]).identity_info(),
        )
        .await
        .unwrap();
    }

    /// The server's migrations and one more, numbered `next`, as a
    /// later version of the server would have them. The number leaves
    /// room below it for the copies of earlier updates that the test
    /// makes up.
    fn migrations_and_one_more() -> (sqlx::migrate::Migrator, i64) {
        let next = MIGRATOR.iter().map(|m| m.version).max().unwrap() + 4;
        let mut migrations = MIGRATOR.iter().cloned().collect::<Vec<_>>();
        migrations.push(sqlx::migrate::Migration::new(
            next,
            "next".into(),
            sqlx::migrate::MigrationType::Simple,
            "CREATE TABLE next (id INTEGER PRIMARY KEY)".into(),
            false,
        ));
        let later = sqlx::migrate::Migrator {
            migrations: migrations.into(),
            ignore_missing: false,
            locking: true,
            no_tx: false,
        };
        (later, next)
    }

    #[tokio::test]
    async fn old_exclusions_hold_only_new_admissions_and_never_single_out_an_account()
    -> anyhow::Result<()> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await?;
        let old = sqlx::migrate::Migrator {
            migrations: MIGRATOR
                .iter()
                .filter(|m| m.version < 7)
                .cloned()
                .collect::<Vec<_>>()
                .into(),
            ..sqlx::migrate::Migrator::DEFAULT
        };
        old.run(&pool).await?;
        let db = Db::from_pool(pool);
        let kim = db.create_user("Kim", "a password").await?.id;
        sqlx::query("INSERT INTO channels(room_id) VALUES('club'),('den'),('elsewhere')")
            .execute(&db.pool)
            .await?;
        sqlx::query("INSERT INTO channel_removals VALUES('club',?)")
            .bind(kim)
            .execute(&db.pool)
            .await?;
        sqlx::query("INSERT INTO channel_removals_remote VALUES('den','sam@example.net'),('club','ana@example.org')").execute(&db.pool).await?;
        db.note_member("club", kim).await?;
        db.migrate().await?;
        db.migrate().await?;
        assert!(db.joins_locked("club").await?);
        assert!(db.joins_locked("den").await?);
        assert!(!db.joins_locked("elsewhere").await?);
        assert_eq!(db.member_status("club", kim).await?, (1, true));
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'channel_removals%'"
            )
            .fetch_one(&db.pool)
            .await?,
            0
        );
        sqlx::query("UPDATE channel_controls SET locked=1")
            .execute(&db.pool)
            .await?;
        sqlx::query("UPDATE channel_controls SET locked=0")
            .execute(&db.pool)
            .await?;
        assert!(db.joins_locked("club").await?);
        assert!(!db.joins_locked("elsewhere").await?);
        sqlx::query("DELETE FROM channels WHERE room_id='club'")
            .execute(&db.pool)
            .await?;
        sqlx::query("INSERT INTO channels(room_id) VALUES('club')")
            .execute(&db.pool)
            .await?;
        assert!(!db.joins_locked("club").await?);
        Ok(())
    }

    /// A migration that has shipped is never edited: a server that ran it
    /// keeps its checksum and refuses to start on a changed one. A change
    /// to the schema goes in a new migration, added here.
    #[test]
    fn shipped_migrations_are_never_edited() {
        const SHIPPED: &[(i64, &str)] = &[
            (1, "8db20360c7f083e7"),
            (2, "d931d73b7b40de1b"),
            (3, "4b3bc446dc538776"),
            (4, "334dfb8b5ea1c379"),
            (5, "4183b5f3282ac150"),
            (6, "673f456d1c506afc"),
            (7, "f4432b213954a596"),
            (8, "9f0c18cc4b408ce8"),
            (9, "e96f3a2f96291aa6"),
            (10, "0da9afe47be6654d"),
            (11, "3e18b481fd77bb50"),
            (12, "8c5339b17e15d685"),
            (13, "ecb63b435e0012c7"),
            (14, "0c19945f069f0e8d"),
            (15, "28d8d779bb39f831"),
            (16, "1414a7f34f602d64"),
            (17, "fc9d9391a6a2324a"),
            (18, "fc19084e7e0b7ca0"),
            (19, "03cb3a0aabc6b7d0"),
            (20, "9d39c5142f5e5671"),
            (21, "8a7a3e6dfae86bf9"),
            (22, "57fb5220399a8315"),
            (23, "39541563cfcf7964"),
            (24, "6defd68ff8885cc1"),
            (25, "ae23ef4f49f01235"),
            (26, "a31e1bb1bd00a3b9"),
            (27, "22a39eb4a5b2057b"),
            (28, "1cd43b9315dd1acb"),
            (29, "7b9b51a2fb6b8d3b"),
        ];
        let found = MIGRATOR
            .iter()
            .map(|m| {
                let hex: String = m.checksum[..8].iter().map(|b| format!("{b:02x}")).collect();
                (m.version, hex)
            })
            .collect::<Vec<_>>();
        for (version, checksum) in SHIPPED {
            assert!(
                found.iter().any(|(v, c)| v == version && c == checksum),
                "migration {version} was edited after it shipped: put the change in a new migration"
            );
        }
        assert_eq!(
            found.len(),
            SHIPPED.len(),
            "a new migration: add its version and checksum to SHIPPED"
        );
    }

    #[tokio::test]
    async fn a_copy_is_kept_before_migrating_and_only_the_last_three() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hermod.db");
        let db = Db::open(&path).await.unwrap();
        // A new database had nothing to copy, and one up to date has
        // nothing to run.
        assert!(backups(&path).is_empty());
        assert!(db.pending_migrations().await.unwrap().is_empty());
        assert_eq!(db.backup_before_migrating(&path).await.unwrap(), None);
        db.create_user("Kim", "correct horse").await.unwrap();

        // The next version of the server has one migration more.
        let (later, next) = migrations_and_one_more();
        // Copies from earlier updates, and something that is not one.
        for n in next - 3..next {
            std::fs::write(backup_path(&path, n), b"old").unwrap();
        }
        std::fs::write(dir.path().join("hermod.db.before-notes"), b"mine").unwrap();

        let pending = db.pending_of(&later).await.unwrap();
        assert_eq!(pending, [(next, "next".to_string())]);
        let copy = db
            .backup_before(&path, &later)
            .await
            .unwrap()
            .expect("a copy");
        assert_eq!(copy, backup_path(&path, next));
        assert_eq!(
            copy.file_name().unwrap().to_string_lossy(),
            format!("hermod.db.before-{next:04}")
        );
        // The newest three stay; what is not a copy is left alone.
        assert_eq!(
            backups(&path),
            vec![
                backup_path(&path, next - 2),
                backup_path(&path, next - 1),
                copy.clone()
            ]
        );
        assert!(dir.path().join("hermod.db.before-notes").exists());

        // The copy is a whole database, as it was.
        let copied = Db::open_read_only(&copy).await.unwrap();
        assert!(copied.find_user("kim").await.unwrap().is_some());
        assert_eq!(copied.pending_of(&later).await.unwrap().len(), 1);
        copied.close().await;

        // A copy left by an update that did not finish is replaced.
        db.backup_before(&path, &later).await.unwrap();
        assert_eq!(backups(&path).len(), 3);
        db.close().await;
    }

    /// The number of a deleted account, login or note is never given
    /// out again. A connection that outlives its account for a moment
    /// is known by those numbers, and must not become the next
    /// account's; a late acknowledgement of a note must not delete a
    /// newer one.
    #[tokio::test]
    async fn the_number_of_what_was_deleted_is_not_given_out_again() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        let sams = db
            .issue_token(sam.id, TokenKind::Device, "Phone")
            .await
            .unwrap();
        let sams = db
            .use_token(&sams, TokenKind::Device)
            .await
            .unwrap()
            .unwrap()
            .token_id;
        assert!(db.delete_user("Sam").await.unwrap());
        // The newest account went, and the newest login with it.
        let bo = db.create_user("Bo", "bo password").await.unwrap();
        assert_ne!(bo.id, sam.id);
        let bos = db
            .issue_token(bo.id, TokenKind::Device, "Phone")
            .await
            .unwrap();
        let bos = db
            .use_token(&bos, TokenKind::Device)
            .await
            .unwrap()
            .unwrap()
            .token_id;
        assert_ne!(bos, sams);
        // The same for a note that was taken out of the inbox.
        let first = db.deliver_to(kim.id, b"one", None).await.unwrap().unwrap();
        db.ack_inbox(kim.id, first.id).await.unwrap();
        let second = db.deliver_to(kim.id, b"two", None).await.unwrap().unwrap();
        assert_ne!(second.id, first.id);
        db.ack_inbox(kim.id, first.id).await.unwrap();
        assert_eq!(db.inbox(kim.id).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_database_from_a_newer_server_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hermod.db");
        let db = Db::open(&path).await.unwrap();
        // Reopening is fine: every migration has run already.
        drop(db);
        let db = Db::open(&path).await.unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations \
             (version, description, success, checksum, execution_time) \
             VALUES (99999, 'from the future', 1, x'00', 0)",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        db.pool.close().await;
        let err = Db::open(&path).await.err().expect("refused");
        assert!(
            format!("{err:#}").contains("older than the database"),
            "{err:#}"
        );
    }

    /// A new account gets no name that looks like an account's: the
    /// letters r and n for an m, a Cyrillic letter for a Latin one. The
    /// same name written another way is "taken".
    #[tokio::test]
    async fn a_new_account_gets_no_name_that_looks_like_another() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hermod.db");
        let db = Db::open(&path).await.unwrap();
        db.create_user("Kim", "correct horse").await.unwrap();
        for other in ["Kirn", "\u{41a}im", "K\u{456}m"] {
            match db.create_user(other, "correct horse").await {
                Err(AuthError::LooksLike(name)) => assert_eq!(name, "Kim", "{other}"),
                other => panic!("{other:?}"),
            }
            assert_eq!(
                db.account_looks_like(other).await.unwrap().as_deref(),
                Some("Kim")
            );
        }
        assert!(matches!(
            db.create_user("KIM", "correct horse").await,
            Err(AuthError::Taken(_))
        ));
        assert_eq!(db.account_looks_like("kim").await.unwrap(), None);
        assert_eq!(db.account_looks_like("Kimi").await.unwrap(), None);
        db.create_user("Kimi", "correct horse").await.unwrap();

        // An invitation is not used up by a name that is refused.
        let code = db.create_invite(None, 1, 1).await.unwrap().code;
        let record = b"record";
        assert!(matches!(
            db.create_account_with_record(
                "Kirn",
                record,
                NewAccount::Active { admin: false },
                Some(&code),
                false
            )
            .await,
            Err(AuthError::LooksLike(_))
        ));
        assert!(db.invite_valid(&code).await.unwrap());
    }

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
    async fn logging_out_browsers_or_everyone() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        let issue = |user, kind| {
            let db = db.clone();
            async move { db.issue_token(user, kind, "x").await.unwrap() }
        };
        let alive = |token: String, kind| {
            let db = db.clone();
            async move { db.use_token(&token, kind).await.unwrap().is_some() }
        };
        let generation = |user| {
            let db = db.clone();
            async move {
                db.account_by_id(user)
                    .await
                    .unwrap()
                    .unwrap()
                    .auth_generation
            }
        };

        // One account's browsers: its apps and others' browsers stay.
        let kim_web = issue(kim.id, TokenKind::Web).await;
        let kim_phone = issue(kim.id, TokenKind::Device).await;
        let sam_web = issue(sam.id, TokenKind::Web).await;
        assert_eq!(db.end_web_logins(Some(kim.id)).await.unwrap(), 1);
        assert!(!alive(kim_web, TokenKind::Web).await);
        assert!(alive(kim_phone.clone(), TokenKind::Device).await);
        assert!(alive(sam_web.clone(), TokenKind::Web).await);
        assert_eq!(generation(kim.id).await, 0);

        // Everyone's browsers: apps stay, open connections are not touched.
        let kim_web = issue(kim.id, TokenKind::Web).await;
        assert_eq!(db.end_web_logins(None).await.unwrap(), 2);
        assert!(!alive(kim_web, TokenKind::Web).await);
        assert!(!alive(sam_web, TokenKind::Web).await);
        assert!(alive(kim_phone.clone(), TokenKind::Device).await);
        assert_eq!(generation(sam.id).await, 0);

        // Everyone, everywhere: every token goes, and every connection
        // still open ends at the next check.
        let sam_web = issue(sam.id, TokenKind::Web).await;
        db.end_every_login().await.unwrap();
        assert!(!alive(kim_phone, TokenKind::Device).await);
        assert!(!alive(sam_web, TokenKind::Web).await);
        assert_eq!(generation(kim.id).await, 1);
        assert_eq!(generation(sam.id).await, 1);
    }

    #[tokio::test]
    async fn ending_every_login_moves_the_auth_generation_on() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "first password").await.unwrap();
        let generation = |db: &Db| {
            let db = db.clone();
            async move {
                db.account_by_id(kim.id)
                    .await
                    .unwrap()
                    .unwrap()
                    .auth_generation
            }
        };
        assert_eq!(generation(&db).await, 0);
        let token = db
            .issue_token(kim.id, TokenKind::Device, "phone")
            .await
            .unwrap();
        db.set_password("kim", "second password").await.unwrap();
        assert_eq!(generation(&db).await, 1);
        assert!(
            db.use_token(&token, TokenKind::Device)
                .await
                .unwrap()
                .is_none(),
            "a new password logs every device out"
        );
        assert_eq!(
            db.verify("Kim", "second password")
                .await
                .unwrap()
                .auth_generation,
            1
        );
        db.revoke_all_tokens(kim.id).await.unwrap();
        assert_eq!(generation(&db).await, 2);
        db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", true)
            .await
            .unwrap();
        assert_eq!(generation(&db).await, 3);
        db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", false)
            .await
            .unwrap();
        assert_eq!(generation(&db).await, 3, "enabling ends nothing");
        db.set_admin("Kim", true).await.unwrap();
        assert_eq!(generation(&db).await, 3);
        let found = db.accounts_by_ids(&[kim.id, 999]).await.unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[&kim.id].is_admin());
        let token = db
            .issue_token(kim.id, TokenKind::Device, "phone")
            .await
            .unwrap();
        let id = db
            .use_token(&token, TokenKind::Device)
            .await
            .unwrap()
            .unwrap()
            .token_id;
        assert_eq!(
            db.live_tokens(&[id, 999])
                .await
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>(),
            [id]
        );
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

        assert!(
            db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", true)
                .await
                .unwrap()
        );
        assert!(matches!(
            db.verify("Kim", "second password").await,
            Err(AuthError::Disabled)
        ));
        db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", false)
            .await
            .unwrap();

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
    async fn read_marks_go_with_the_account() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        assert_eq!(db.put_marks(kim.id, 0, b"marks").await.unwrap(), Ok(1));
        assert!(db.delete_user("Kim").await.unwrap());
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM read_marks")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn the_newest_read_receipt_of_each_account_is_kept_for_the_others() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        // None for a room this server does not have.
        db.put_seen("room", kim.id, 1, 1, b"none").await.unwrap();
        assert_eq!(
            db.create_room("room", &[1; 32], &[1], &[], false, None)
                .await
                .unwrap(),
            Ok(true)
        );
        db.put_seen("room", kim.id, 2, 1, b"old").await.unwrap();
        db.put_seen("room", kim.id, 3, 2, b"new").await.unwrap();
        db.put_seen("room", sam.id, 4, 2, b"sam's").await.unwrap();
        assert_eq!(
            db.seen("room", sam.id).await.unwrap(),
            vec![(3, 2, b"new".to_vec())]
        );
        assert_eq!(
            db.seen("room", kim.id).await.unwrap(),
            vec![(4, 2, b"sam's".to_vec())]
        );
        // They go with the account.
        assert!(db.delete_user("Kim").await.unwrap());
        assert!(db.seen("room", sam.id).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn public_rooms_cannot_start_early_or_be_made_closable() {
        let db = Db::open_in_memory().await.unwrap();
        let key =
            hermod_e2ee::RoomKey::for_channel("Hiking", "example.org", hermod_proto::Reach::Local);
        let room = key.id();
        let auth = key.auth_key();
        for closable in [true, false] {
            assert!(
                db.create_room(&room, &auth, &[1], &[], closable, None)
                    .await
                    .unwrap()
                    .is_err()
            );
            assert!(db.room(&room).await.unwrap().is_none());
        }
        db.create_channel(
            "Hiking",
            "example.org",
            None,
            None,
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(
            db.create_room(&room, &auth, &[1], &[], true, None)
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            db.create_room(&room, &auth, &[1], &[], false, None)
                .await
                .unwrap(),
            Ok(true)
        );
        assert!(!db.delete_room(&room).await.unwrap());
    }

    #[tokio::test]
    async fn a_room_that_cannot_be_closed_keeps_its_history() {
        let db = Db::open_in_memory().await.unwrap();
        let made = db.create_room("kept", b"auth", b"info", &[], false, None);
        assert_eq!(made.await.unwrap(), Ok(true));
        db.store_text("kept", None, 1, 0, b"sealed").await.unwrap();
        assert!(!db.delete_room("kept").await.unwrap());
        let all = Window {
            since: 0,
            count: 100,
        };
        let (history, _) = db.history("kept", 0, 10, all).await.unwrap();
        assert_eq!(history.len(), 1, "history stays");
    }

    #[tokio::test]
    async fn channel_directory_names_nobody() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(
            db.create_channel(
                " Hiking ",
                "example.org",
                None,
                None,
                hermod_proto::Reach::Local
            )
            .await
            .unwrap(),
            Ok(Some(NewChannel {
                name: "Hiking".into(),
                took_over: false
            }))
        );
        assert_eq!(
            db.create_channel(
                "hiking",
                "example.org",
                None,
                None,
                hermod_proto::Reach::Local
            )
            .await
            .unwrap(),
            Ok(None),
            "taken"
        );
        assert!(
            db.create_channel("a@b", "example.org", None, None, hermod_proto::Reach::Local)
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(
            db.find_channel("HIKING", "example.org", None)
                .await
                .unwrap(),
            Some(("Hiking".to_string(), hermod_proto::Reach::Local))
        );
        // Asked for as one that other servers can reach, it is not found.
        assert_eq!(
            db.find_channel(
                "Hiking",
                "example.org",
                Some(hermod_proto::Reach::Federated)
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            db.find_channel("nowhere", "example.org", None)
                .await
                .unwrap(),
            None
        );
        assert_eq!(db.list_channels().await.unwrap(), ["Hiking"]);
        assert!(db.delete_channel("hiking", "example.org").await.unwrap());
        assert!(db.list_channels().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rooms_take_the_first_commit_of_each_epoch() {
        let db = Db::open_in_memory().await.unwrap();
        let made = db.create_room("r", b"auth", b"info0", &[], true, None);
        assert_eq!(made.await.unwrap(), Ok(true));
        let again = db.create_room("r", b"other", b"x", &[], true, None);
        assert_eq!(again.await.unwrap(), Ok(false), "made once");
        let channel = db.create_room("channel", b"auth", b"info0", &[], false, None);
        assert_eq!(channel.await.unwrap(), Ok(true));
        assert!(!db.delete_room("channel").await.unwrap(), "channels stay");
        assert_eq!(
            db.commit_room("r", 0, b"c0", b"info1", &[], None)
                .await
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            db.commit_room("r", 0, b"late", b"x", &[], None)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            db.room("r").await.unwrap(),
            Some((b"auth".to_vec(), 1, b"info1".to_vec()))
        );
        assert_eq!(
            db.room_commits("r", 0).await.unwrap(),
            [RoomCommit {
                epoch: 0,
                commit: b"c0".to_vec(),
                accept: None,
            }]
        );
        assert!(db.delete_room("r").await.unwrap());
        assert_eq!(db.room("r").await.unwrap(), None);
        assert!(db.room_commits("r", 0).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn rooms_keep_only_the_commits_a_fetch_can_use() {
        let db = Db::open_in_memory().await.unwrap();
        db.create_room("r", b"auth", b"info", &[], false, None)
            .await
            .unwrap()
            .unwrap();
        let total = MAX_FETCH_COMMITS + 10;
        for epoch in 0..total {
            let made = db
                .commit_room("r", epoch, b"c", b"info", &[], None)
                .await
                .unwrap();
            assert_eq!(made, Some(epoch + 1));
        }
        let kept = db.room_commits("r", 0).await.unwrap();
        assert_eq!(kept.len() as u64, MAX_FETCH_COMMITS);
        assert_eq!(kept[0].epoch, total - MAX_FETCH_COMMITS, "the oldest go");
        assert_eq!(kept.last().unwrap().epoch, total - 1);
    }

    #[tokio::test]
    async fn an_unreadable_channel_state_cannot_open_without_its_rules() {
        let db = Db::open_in_memory().await.unwrap();
        local_owner(&db).await;
        db.create_channel(
            "hiking",
            "example.org",
            Some(&new_channel_state(1)),
            None,
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap();
        // A state that does not read.
        sqlx::query("UPDATE channels SET state = ? WHERE name = 'hiking'")
            .bind(r#"{"rosters":[{"roster":5}]}"#)
            .execute(&db.pool)
            .await
            .unwrap();
        let room =
            hermod_proto::channel_room_id("hiking", "example.org", hermod_proto::Reach::Local);
        assert_eq!(
            db.channel_by_room(&room).await.unwrap_err().to_string(),
            "Unreadable channel authority."
        );
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT name FROM channels WHERE room_id=?")
                .bind(room)
                .fetch_one(&db.pool)
                .await
                .unwrap(),
            "hiking"
        );
        assert!(db.public_list(0, 10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn push_watches_not_set_again_expire() {
        let db = Db::open_in_memory().await.unwrap();
        db.create_room("r", b"auth", b"info", &[], false, None)
            .await
            .unwrap()
            .unwrap();
        assert!(
            db.watch("r", "old", "https://a.example.org/1", b"k", b"a")
                .await
                .unwrap()
        );
        assert!(
            db.watch("r", "new", "https://a.example.org/2", b"k", b"a")
                .await
                .unwrap()
        );
        let age = |watch: &'static str, days: i64| {
            sqlx::query(
                "UPDATE room_watches SET refreshed_at = unixepoch() - ? * 86400 WHERE watch = ?",
            )
            .bind(days)
            .bind(watch)
            .execute(&db.pool)
        };
        age("old", WATCH_DAYS + 1).await.unwrap();
        age("new", WATCH_DAYS - 1).await.unwrap();
        // Setting a watch again starts its time over.
        assert!(
            db.watch("r", "new", "https://a.example.org/2", b"k", b"a")
                .await
                .unwrap()
        );
        age("new", 0).await.unwrap();
        db.sweep().await.unwrap();
        let left: Vec<String> = db
            .watches("r")
            .await
            .unwrap()
            .into_iter()
            .map(|(w, _)| w)
            .collect();
        assert_eq!(left, ["new"]);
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
        assert!(
            db.register_device("device01", kim.id, None, true)
                .await
                .unwrap()
        );
        let cert = DeviceCert {
            address: "kim@a.example".into(),
            device: "device01".into(),
            key: vec![4; 32],
            signature: vec![5; 64],
        };
        db.set_device_cert("device01", kim.id, &cert).await.unwrap();
        let entry = db.directory("KIM").await.unwrap().unwrap();
        assert_eq!(
            (
                entry.name.as_str(),
                &entry.identity,
                entry.devices.as_slice()
            ),
            ("Kim", &identity, [cert.clone()].as_slice())
        );
        assert_eq!(entry.device_list, None);
        // The account's own signed list of its devices is kept as it came,
        // and only ever replaced by a newer one.
        let list = |tag: u8| hermod_proto::SignedDeviceList {
            list: vec![tag],
            signature: vec![tag; 64],
        };
        assert!(
            db.set_device_list(kim.id, 2, &list(2), 0, &[])
                .await
                .unwrap()
        );
        assert!(
            !db.set_device_list(kim.id, 2, &list(3), 0, &[])
                .await
                .unwrap()
        );
        assert!(
            !db.set_device_list(kim.id, 1, &list(1), 0, &[])
                .await
                .unwrap()
        );
        assert_eq!(db.device_list(kim.id).await.unwrap(), Some(list(2)));
        assert_eq!(
            db.directory("kim").await.unwrap().unwrap().device_list,
            Some(list(2))
        );
        assert!(
            db.set_device_list(kim.id, 3, &list(3), 0, &[])
                .await
                .unwrap()
        );
        // Another account cannot take the device id.
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        assert!(
            !db.register_device("device01", sam.id, None, true)
                .await
                .unwrap()
        );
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

        // The read marks are versioned as the vault is, apart from it.
        assert_eq!(db.marks(kim.id).await.unwrap(), (0, None));
        assert_eq!(db.put_marks(kim.id, 0, b"read").await.unwrap(), Ok(1));
        assert_eq!(
            db.put_marks(kim.id, 0, b"stale").await.unwrap(),
            Err((1, Some(b"read".to_vec())))
        );
        assert_eq!(db.put_marks(kim.id, 1, b"heard").await.unwrap(), Ok(2));
        assert_eq!(
            db.marks(kim.id).await.unwrap(),
            (2, Some(b"heard".to_vec()))
        );
        assert_eq!(db.vault(kim.id).await.unwrap(), (2, Some(b"two".to_vec())));
        assert_eq!(db.marks(sam.id).await.unwrap(), (0, None));

        assert_eq!(db.inbox_owner("kim").await.unwrap(), Some(kim.id));
        let item = db
            .deliver_to(kim.id, b"sealed", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(db.inbox(kim.id).await.unwrap(), std::slice::from_ref(&item));
        db.ack_inbox(sam.id, item.id).await.unwrap();
        assert_eq!(
            db.inbox(kim.id).await.unwrap().len(),
            1,
            "only its owner deletes it"
        );
        db.ack_inbox(kim.id, item.id).await.unwrap();
        assert!(db.inbox(kim.id).await.unwrap().is_empty());
        assert_eq!(db.inbox_owner("nobody").await.unwrap(), None);
        db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", true)
            .await
            .unwrap();
        assert_eq!(db.inbox_owner("kim").await.unwrap(), None);
        assert_eq!(db.directory("kim").await.unwrap(), None);
    }

    /// Every way of making an account goes through `check_username`,
    /// which refuses a wide or small form of a sign that addresses keep
    /// for themselves: stored, it would be the sign.
    #[test]
    fn no_account_is_named_like_an_address_on_another_server() {
        for name in [
            "kim@example.net",
            "kim\u{ff20}example.net",
            "kim\u{fe6b}example.net",
            "\u{ff03}General",
            "\u{ff06}General",
        ] {
            assert!(
                matches!(check_username(name), Err(AuthError::Invalid(_))),
                "{name:?}"
            );
        }
        assert_eq!(check_username(" Kim ").ok().as_deref(), Some("Kim"));
    }

    #[tokio::test]
    async fn signups_wait_for_approval() {
        let db = Db::open_in_memory().await.unwrap();
        assert_eq!(
            db.signup_mode().await.unwrap(),
            hermod_proto::SignupMode::Closed
        );
        db.set_signup_mode(hermod_proto::SignupMode::Approval)
            .await
            .unwrap();
        assert_eq!(
            db.signup_mode().await.unwrap(),
            hermod_proto::SignupMode::Approval
        );

        db.create_account(
            "Ana",
            "ana password",
            NewAccount::Pending {
                note: "Hi, I am Kim's sister".into(),
            },
            false,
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
            false,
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
            .create_account(
                "Ingrid",
                "ingrid password",
                NewAccount::Active { admin: true },
                false,
            )
            .await
            .unwrap();
        assert!(root.is_admin());
        db.create_user("Kim", "kim password").await.unwrap();
        assert!(!db.verify("Kim", "kim password").await.unwrap().is_admin());
        assert!(db.set_admin("kim", true).await.unwrap());
        assert!(db.verify("Kim", "kim password").await.unwrap().is_admin());
        let list = db.account_list().await.unwrap();
        assert!(list.iter().all(|a| a.role == Some(ServerRole::Admin)));
        // Roles: owner over admin over moderator, and set_role leaves
        // owners alone.
        db.create_user("Sam", "sam password").await.unwrap();
        assert!(
            db.set_role("Sam", Some(ServerRole::Moderator))
                .await
                .unwrap()
        );
        let role = |name: &'static str| {
            let db = db.clone();
            async move { db.find_user(name).await.unwrap().unwrap().role }
        };
        assert_eq!(role("Sam").await, Some(ServerRole::Moderator));
        assert!(db.set_role("Sam", Some(ServerRole::Admin)).await.unwrap());
        assert_eq!(role("Sam").await, Some(ServerRole::Admin));
        assert!(db.set_role("Sam", None).await.unwrap());
        assert_eq!(role("Sam").await, None);
        db.set_owner("Kim", true).await.unwrap();
        assert!(!db.set_role("Kim", None).await.unwrap());
        assert_eq!(role("Kim").await, Some(ServerRole::Owner));
        assert!(db.set_role("Sam", Some(ServerRole::Owner)).await.is_err());
    }

    fn maker(user_id: i64) -> Maker {
        Maker {
            user_id,
            per_account: 0,
            private_per_account: 0,
            staff: false,
        }
    }

    #[tokio::test]
    async fn invite_only_channels_have_a_pool_of_their_own() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        let sam = db.create_user("Sam", "sam password").await.unwrap();
        local_owner(&db).await;
        let state = || new_channel_state(1);
        let pool = |user_id| Maker {
            per_account: 1,
            private_per_account: 2,
            ..maker(user_id)
        };
        let rooms: Vec<String> = (0..5).map(|n| format!("room-{n}")).collect();
        let auth = |label: &str| {
            hermod_proto::keys::room_auth_key(&hermod_proto::keys::hashed(
                "test room",
                &[label.as_bytes()],
            ))
        };
        let make = |room: &str, by: Maker| {
            let (db, room) = (db.clone(), room.to_string());
            async move {
                db.create_private_channel(
                    "example.org",
                    &auth(&room),
                    &state(),
                    by,
                    hermod_proto::Reach::Local,
                )
                .await
                .unwrap()
            }
        };
        assert_eq!(db.channels_made(kim.id).await.unwrap(), (0, 0));
        // Two, and no third. A public channel is not one of them, and
        // has its own count.
        assert_eq!(make(&rooms[0], pool(kim.id)).await, Ok(true));
        db.create_channel(
            "A",
            "example.org",
            None,
            Some(pool(kim.id)),
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(make(&rooms[1], pool(kim.id)).await, Ok(true));
        assert_eq!(
            make(&rooms[2], pool(kim.id)).await.unwrap_err(),
            "You have 2 invite-only channels, the most this server allows one account. Deleting one frees a slot."
        );
        assert_eq!(
            db.create_channel(
                "B",
                "example.org",
                None,
                Some(pool(kim.id)),
                hermod_proto::Reach::Local
            )
            .await
            .unwrap()
            .unwrap_err(),
            "You have 1 public channels, the most this server allows one account. Deleting one frees a slot."
        );
        assert_eq!(db.channels_made(kim.id).await.unwrap(), (1, 2));
        // Another account has its own pool, and what Kim has made does
        // not count in it.
        assert_eq!(make(&rooms[2], pool(sam.id)).await, Ok(true));
        assert_eq!(db.channels_made(sam.id).await.unwrap(), (0, 1));
        // An admin gives her account its own number: more, none at all,
        // and the server's again.
        assert_eq!(db.private_channels_most(kim.id).await.unwrap(), None);
        db.set_private_channels_most(kim.id, Some(3)).await.unwrap();
        assert_eq!(db.private_channels_most(kim.id).await.unwrap(), Some(3));
        assert_eq!(make(&rooms[3], pool(kim.id)).await, Ok(true));
        assert!(make(&rooms[4], pool(kim.id)).await.is_err());
        db.set_private_channels_most(kim.id, Some(0)).await.unwrap();
        assert_eq!(make(&rooms[4], pool(kim.id)).await, Ok(true));
        db.set_private_channels_most(kim.id, None).await.unwrap();
        assert!(make("room-5", pool(kim.id)).await.is_err());
        // A deleted channel frees its slot.
        for room in &rooms[..2] {
            db.close_channel(&hermod_proto::room_id(&auth(room)))
                .await
                .unwrap()
                .unwrap();
        }
        db.close_channel(&hermod_proto::room_id(&auth(&rooms[3])))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(db.channels_made(kim.id).await.unwrap(), (1, 1));
        assert_eq!(make("room-5", pool(kim.id)).await, Ok(true));
        assert!(make("room-6", pool(kim.id)).await.is_err());
        // The server's staff are not limited.
        let staff = Maker {
            staff: true,
            ..pool(kim.id)
        };
        assert_eq!(make("room-6", staff).await, Ok(true));
        // A server with no limit.
        let unlimited = Maker {
            private_per_account: 0,
            ..pool(sam.id)
        };
        for n in 0..4 {
            assert_eq!(make(&format!("sam-{n}"), unlimited).await, Ok(true));
        }
    }

    #[tokio::test]
    async fn per_account_counts_the_channels_an_account_still_has() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        let limited = Maker {
            per_account: 1,
            ..maker(kim.id)
        };
        let room = hermod_proto::channel_room_id("A", "example.org", hermod_proto::Reach::Local);
        db.create_channel(
            "A",
            "example.org",
            None,
            Some(limited),
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert!(
            db.create_channel(
                "B",
                "example.org",
                None,
                Some(limited),
                hermod_proto::Reach::Local
            )
            .await
            .unwrap()
            .is_err()
        );
        let staff = Maker {
            staff: true,
            ..limited
        };
        assert!(
            db.create_channel(
                "B",
                "example.org",
                None,
                Some(staff),
                hermod_proto::Reach::Local
            )
            .await
            .unwrap()
            .unwrap()
            .is_some()
        );
        // Closed, they no longer count.
        db.close_channel(&room).await.unwrap().unwrap();
        let b = hermod_proto::channel_room_id("B", "example.org", hermod_proto::Reach::Local);
        db.close_channel(&b).await.unwrap().unwrap();
        db.create_channel(
            "C",
            "example.org",
            None,
            Some(limited),
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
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
        db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", true)
            .await
            .unwrap();
        assert!(
            db.use_token(&device, TokenKind::Device)
                .await
                .unwrap()
                .is_none()
        );
        db.set_disabled(crate::db::RestrictionBy::fixture(), "Kim", false)
            .await
            .unwrap();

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
        let path = dir.path().join("hermod.db");
        {
            let db = Db::open(&path).await.unwrap();
            db.create_user("Kim", "correct horse").await.unwrap();
        }
        let db = Db::open(&path).await.unwrap();
        db.verify("Kim", "correct horse").await.unwrap();
    }

    #[tokio::test]
    async fn accounts_make_only_so_many_channels_and_rooms() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        for i in 0..MAX_CHANNELS_PER_ACCOUNT {
            let name = format!("Channel{i}");
            let made = db.create_channel(
                &name,
                "example.org",
                None,
                Some(maker(kim.id)),
                hermod_proto::Reach::Local,
            );
            let made = made.await.unwrap().unwrap().unwrap();
            assert_eq!(made.name, name);
        }
        let one_more = db.create_channel(
            "OneMore",
            "example.org",
            None,
            Some(maker(kim.id)),
            hermod_proto::Reach::Local,
        );
        assert!(one_more.await.unwrap().is_err());
        assert_eq!(
            db.find_channel("OneMore", "example.org", None)
                .await
                .unwrap(),
            None
        );
        // A name already taken costs nothing and says so.
        let taken = db.create_channel(
            "Channel0",
            "example.org",
            None,
            Some(maker(kim.id)),
            hermod_proto::Reach::Local,
        );
        assert_eq!(taken.await.unwrap(), Ok(None));
        let room =
            hermod_proto::channel_room_id("Channel7", "example.org", hermod_proto::Reach::Local);
        assert_eq!(
            db.channel_by_room(&room).await.unwrap().map(|(n, _)| n),
            Some(Some("Channel7".into()))
        );

        for i in 0..MAX_ROOMS_PER_DAY {
            let id = format!("room{i}");
            let made = db.create_room(&id, b"a", b"g", &[], true, Some(kim.id));
            assert_eq!(made.await.unwrap(), Ok(true));
        }
        let made = db.create_room("one-more", b"a", b"g", &[], true, Some(kim.id));
        assert!(made.await.unwrap().is_err());
        assert_eq!(db.room("one-more").await.unwrap(), None);
    }

    #[tokio::test]
    async fn channel_rooms_follow_the_servers_domain() {
        let db = Db::open_in_memory().await.unwrap();
        db.create_channel(
            "Hiking",
            "example.org",
            None,
            None,
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap();
        // The server starts with another domain in its configuration.
        db.rehome_channel_rooms("example.net").await.unwrap();
        let room =
            hermod_proto::channel_room_id("Hiking", "example.net", hermod_proto::Reach::Local);
        assert!(db.channel_by_room(&room).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn a_saved_login_cannot_take_another_devices_id() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        let phone = db
            .issue_token(kim.id, TokenKind::Device, "Phone")
            .await
            .unwrap();
        let phone = db.use_token(&phone, TokenKind::Device).await.unwrap();
        let phone = phone.unwrap().token_id;
        let laptop = db
            .issue_token(kim.id, TokenKind::Device, "Laptop")
            .await
            .unwrap();
        let laptop = db.use_token(&laptop, TokenKind::Device).await.unwrap();
        let laptop = laptop.unwrap().token_id;
        let claim = |token, take_over| db.register_device("phone-device", kim.id, token, take_over);
        assert!(claim(Some(phone), false).await.unwrap());
        assert!(claim(Some(phone), false).await.unwrap(), "its own again");
        assert!(
            !claim(Some(laptop), false).await.unwrap(),
            "another device's saved login"
        );
        // Logging in with the password again may.
        assert!(claim(Some(laptop), true).await.unwrap());
    }

    /// Moves the channel in `from` to `to`, with `name` for a public one.
    async fn try_move(
        db: &Db,
        from: &str,
        to: &str,
        name: Option<&str>,
        state: &ChannelState,
    ) -> Result<bool, String> {
        db.move_channel(&ChannelMove {
            domain: "example.org",
            open: false,
            per_account: 0,
            private_per_account: 0,
            room: from,
            new_room: to,
            name,
            state,
            epoch: 0,
            data: b"note",
            version: 1,
            signature: b"signature",
        })
        .await
        .unwrap()
    }

    /// A move gives a channel new keys: the room it leaves is due no
    /// fresh ones, and the new room counts as given them at the move.
    #[tokio::test]
    async fn a_move_counts_as_fresh_keys() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        local_owner(&db).await;
        let state = new_channel_state(1);
        let pool = Maker {
            private_per_account: 1,
            ..maker(kim.id)
        };
        db.create_channel(
            "A",
            "example.org",
            Some(&state),
            Some(pool),
            hermod_proto::Reach::Local,
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let room = hermod_proto::channel_room_id("A", "example.org", hermod_proto::Reach::Local);
        assert_eq!(
            db.create_room(&room, &[1], &[1], &[], false, None)
                .await
                .unwrap(),
            Ok(true)
        );
        db.note_said(&room, 1_000).await.unwrap();
        assert_eq!(
            db.refreshes_due(1_000, 0).await.unwrap(),
            std::slice::from_ref(&room)
        );
        // The move takes its own time: a second may tick over while it
        // runs, so it is somewhere between these two.
        let before = crate::history::now();
        let moved = db
            .move_channel(&ChannelMove {
                domain: "example.org",
                open: false,
                per_account: 1,
                private_per_account: 1,
                room: &room,
                new_room: "private-a",
                name: None,
                state: &state,
                epoch: 0,
                data: b"note",
                version: 1,
                signature: b"signature",
            })
            .await
            .unwrap();
        assert_eq!(moved, Ok(false));
        let after = crate::history::now();
        assert!(db.refreshes_due(after + 1, 0).await.unwrap().is_empty());
        // Something said in the new room is due fresh keys a full
        // period after the move, not before.
        db.note_said("private-a", after + 10).await.unwrap();
        assert!(db.refreshes_due(before + 99, 100).await.unwrap().is_empty());
        assert_eq!(
            db.refreshes_due(after + 100, 100).await.unwrap(),
            ["private-a"]
        );
    }

    #[tokio::test]
    async fn a_channel_made_invite_only_joins_its_makers_pool() {
        let db = Db::open_in_memory().await.unwrap();
        let kim = db.create_user("Kim", "kim password").await.unwrap();
        local_owner(&db).await;
        let state = new_channel_state(1);
        let pool = Maker {
            private_per_account: 1,
            ..maker(kim.id)
        };
        for name in ["A", "B"] {
            db.create_channel(
                name,
                "example.org",
                Some(&state),
                Some(pool),
                hermod_proto::Reach::Local,
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        }
        let room = |name: &str| {
            hermod_proto::channel_room_id(name, "example.org", hermod_proto::Reach::Local)
        };
        // Each room has its conversation, as a channel in use does.
        let group = |id: String| {
            let db = db.clone();
            async move {
                assert_eq!(
                    db.create_room(&id, &[1], &[1], &[], false, None)
                        .await
                        .unwrap(),
                    Ok(true)
                );
            }
        };
        group(room("A")).await;
        group(room("B")).await;
        let made_private = |from: String, to: &'static str, most: u32| {
            let (db, state) = (db.clone(), state.clone());
            async move {
                db.move_channel(&ChannelMove {
                    domain: "example.org",
                    open: false,
                    per_account: 1,
                    private_per_account: most,
                    room: &from,
                    new_room: to,
                    name: None,
                    state: &state,
                    epoch: 0,
                    data: b"note",
                    version: 1,
                    signature: b"signature",
                })
                .await
                .unwrap()
            }
        };
        // The first has room in her pool of one. The second does not.
        assert_eq!(made_private(room("A"), "private-a", 1).await, Ok(false));
        assert_eq!(db.channels_made(kim.id).await.unwrap(), (1, 1));
        assert_eq!(
            made_private(room("B"), "private-b", 1).await.unwrap_err(),
            "The account that made this channel has 1 invite-only channels, the most this server allows one account. Deleting one frees a slot."
        );
        // One that is invite-only already moves to a new key, as when
        // someone is banned, whatever the pool holds.
        group("private-a".into()).await;
        let again = db
            .move_channel(&ChannelMove {
                domain: "example.org",
                open: false,
                per_account: 1,
                private_per_account: 1,
                room: "private-a",
                new_room: "private-a2",
                name: None,
                state: &state,
                epoch: 0,
                data: b"note",
                version: 1,
                signature: b"signature",
            })
            .await
            .unwrap();
        assert_eq!(again, Ok(false));
        // With her own number from an admin, or as one of the staff,
        // there is room.
        db.set_private_channels_most(kim.id, Some(2)).await.unwrap();
        assert_eq!(made_private(room("B"), "private-b", 1).await, Ok(false));
        assert_eq!(db.channels_made(kim.id).await.unwrap(), (0, 2));
        // Made public again, each counts as a public channel of hers:
        // one fits the limit of 1 and the other does not.
        group("private-a2".into()).await;
        group("private-b".into()).await;
        let made_public = |from: &'static str, name: &'static str| {
            let (db, state) = (db.clone(), state.clone());
            async move {
                db.move_channel(&ChannelMove {
                    domain: "example.org",
                    open: false,
                    per_account: 1,
                    private_per_account: 1,
                    room: from,
                    new_room: &hermod_proto::channel_room_id(
                        name,
                        "example.org",
                        hermod_proto::Reach::Local,
                    ),
                    name: Some(name),
                    state: &state,
                    epoch: 0,
                    data: b"note",
                    version: 1,
                    signature: b"signature",
                })
                .await
                .unwrap()
            }
        };
        assert_eq!(made_public("private-a2", "C").await, Ok(false));
        assert_eq!(
            made_public("private-b", "D").await.unwrap_err(),
            "The account that made this channel has 1 public channels, the most this server allows one account. Deleting one frees a slot."
        );
        assert_eq!(db.channels_made(kim.id).await.unwrap(), (1, 1));
    }

    /// A server has one public channel of a name, whatever its reach,
    /// and none whose name looks like one it has: another script's
    /// letters, or a capital I for a small l.
    #[tokio::test]
    async fn a_name_that_looks_like_another_is_refused() {
        use hermod_proto::Reach::{Federated, Local};
        const ORG: &str = "example.org";
        let db = Db::open_in_memory().await.unwrap();
        local_owner(&db).await;
        let state = new_channel_state(1);
        let make = |name: &'static str, reach| {
            let db = db.clone();
            let signed = state.clone();
            async move {
                db.create_channel(name, ORG, Some(&signed), None, reach)
                    .await
                    .unwrap()
                    .map(|made| made.is_some())
            }
        };
        let like = |name: &str| {
            Err(format!(
                "That name looks too much like {name}, which already exists."
            ))
        };
        assert_eq!(make("Help", Local).await, Ok(true));
        // The name itself is taken, however it is written, by a channel
        // of either reach.
        for (name, reach) in [("help", Local), ("HELP", Federated), ("Help", Federated)] {
            assert_eq!(make(name, reach).await, Ok(false), "{name} {reach:?}");
        }
        // Cyrillic En, Ie and Er; one Cyrillic letter among Latin ones;
        // a Greek capital; a capital I and a digit one for the small l;
        // and in another letter case.
        for name in [
            "\u{41d}\u{435}l\u{440}",
            "H\u{435}lp",
            "\u{397}elp",
            "HeIp",
            "He1p",
            "h\u{415}LP",
        ] {
            for reach in [Local, Federated] {
                assert_eq!(make(name, reach).await, like("Help"), "{name} {reach:?}");
            }
        }
        // Names that only share letters are other names.
        assert_eq!(make("Helper", Local).await, Ok(true));
        assert_eq!(
            make("\u{41f}\u{43e}\u{43c}\u{43e}\u{449}\u{44c}", Federated).await,
            Ok(true)
        );
        let kept: Option<String> =
            sqlx::query_scalar("SELECT skeleton FROM channels WHERE name = 'Help'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(kept, Some(hermod_proto::channel_skeleton("Help")));

        // A name on the public list counts, and is held to the same.
        for room in ["den", "cave"] {
            sqlx::query("INSERT INTO channels (name, room_id,state) VALUES (NULL, ?,?)")
                .bind(room)
                .bind(serde_json::to_string(&state).unwrap())
                .execute(&db.pool)
                .await
                .unwrap();
        }
        let list = |room: &'static str, name: &'static str| {
            let db = db.clone();
            async move {
                db.list_channel(room, name, ORG, None)
                    .await
                    .unwrap()
                    .map(|l| l.name)
            }
        };
        assert_eq!(list("den", "He\u{4cf}p").await.map(|_| true), like("Help"));
        assert_eq!(list("den", "Garden").await, Ok("Garden".into()));
        // Cyrillic a.
        assert_eq!(make("G\u{430}rden", Local).await, like("Garden"));
        assert_eq!(
            list("cave", "G\u{430}rden").await.map(|_| true),
            like("Garden")
        );
        // Its own listing does not count against it.
        assert_eq!(list("den", "GARDEN").await, Ok("GARDEN".into()));
        assert_eq!(list("den", "G\u{430}rden").await, Ok("G\u{430}rden".into()));
        assert_eq!(make("Garden", Local).await, like("G\u{430}rden"));

        // An invite-only channel made public takes no such name either,
        // nor one that a channel of the other reach has.
        let room = |name: &str, reach| hermod_proto::channel_room_id(name, ORG, reach);
        let go = |from: String, to: String, name: &'static str, open| {
            let (db, state) = (db.clone(), state.clone());
            async move {
                db.move_channel(&ChannelMove {
                    domain: ORG,
                    open,
                    per_account: 0,
                    private_per_account: 0,
                    room: &from,
                    new_room: &to,
                    name: Some(name),
                    state: &state,
                    epoch: 0,
                    data: b"note",
                    version: 1,
                    signature: b"signature",
                })
                .await
                .unwrap()
            }
        };
        assert_eq!(
            go("cave".into(), room("HeIp", Local), "HeIp", false).await,
            like("Help")
        );
        // The room its name gives a channel on this server only is the
        // one Helper is in. The room it gives one that other servers
        // can reach is free, and the name is still taken.
        assert_eq!(
            go("cave".into(), room("helper", Local), "helper", false).await,
            Err("That conversation already exists.".into())
        );
        assert_eq!(
            go("cave".into(), room("helper", Federated), "helper", true).await,
            Err("A channel with that name already exists.".into())
        );
        // A channel opened to other servers keeps its own name: neither
        // it nor its skeleton counts against it.
        let help = room("Help", Local);
        assert_eq!(
            db.create_room(&help, &[1], &[1], &[], false, None)
                .await
                .unwrap(),
            Ok(true)
        );
        assert_eq!(
            go(help, room("Help", Federated), "Help", true).await,
            Ok(false)
        );
        assert_eq!(
            db.find_channel("help", ORG, None).await.unwrap(),
            Some(("Help".into(), Federated))
        );
        assert_eq!(make("He1p", Local).await, like("Help"));

        assert_eq!(make("Gard\u{435}n", Local).await, like("G\u{430}rden"));
    }

    #[tokio::test]
    async fn moves_hold_a_name_only_when_made_invite_only_and_are_counted() {
        let db = Db::open_in_memory().await.unwrap();
        local_owner(&db).await;
        let state = new_channel_state(1);
        let room = |name: &str| {
            hermod_proto::channel_room_id(name, "example.org", hermod_proto::Reach::Local)
        };
        let group = |id: String| {
            let db = db.clone();
            async move {
                assert_eq!(
                    db.create_room(&id, &[1], &[1], &[], false, None)
                        .await
                        .unwrap(),
                    Ok(true)
                );
            }
        };
        let made = db
            .create_channel(
                "A",
                "example.org",
                Some(&new_channel_state(1)),
                None,
                hermod_proto::Reach::Local,
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!made.took_over);
        group(room("A")).await;

        // Renamed: the old name is free for anyone at once, and taking it
        // forgets the note there.
        let (a, b) = (room("A"), room("B"));
        assert_eq!(try_move(&db, &a, &b, Some("B"), &state).await, Ok(false));
        // A message on its way as the channel moved is not kept there.
        assert_eq!(db.store_text(&a, None, 1, 0, b"late").await.unwrap(), None);
        assert!(db.rooms_with_items().await.unwrap().is_empty());
        let made = db
            .create_channel("a", "example.org", None, None, hermod_proto::Reach::Local)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(made.took_over, "the old room was in use");
        assert_eq!(db.moved_room(&a).await.unwrap(), None);
        assert_eq!(db.room(&a).await.unwrap(), None, "its group is gone");

        // Made invite-only: the old name is held, for members who were
        // away to find where it went.
        group(b.clone()).await;
        assert_eq!(try_move(&db, &b, "p0", None, &state).await, Ok(false));
        let refused = db
            .create_channel("B", "example.org", None, None, hermod_proto::Reach::Local)
            .await;
        assert!(
            refused
                .unwrap()
                .unwrap_err()
                .contains("made invite-only recently")
        );

        // Moves between invite-only rooms (as when banning) are never
        // counted.
        for i in 0..2 * MAX_NAME_MOVES {
            group(format!("p{i}")).await;
            let (from, to) = (format!("p{i}"), format!("p{}", i + 1));
            let moved = try_move(&db, &from, &to, None, &state).await;
            assert_eq!(moved, Ok(false), "move {i}");
        }
        // Moves to or from a name are: two so far, three more may go.
        let mut at = format!("p{}", 2 * MAX_NAME_MOVES);
        for (i, to) in ["C", "q1", "D", "q2"].into_iter().enumerate() {
            group(at.clone()).await;
            let (to_room, name) = if to.starts_with('q') {
                (to.to_string(), None)
            } else {
                (room(to), Some(to))
            };
            let moved = try_move(&db, &at, &to_room, name, &state).await;
            if i < 3 {
                assert_eq!(moved, Ok(false), "move to {to}");
                at = to_room;
            } else {
                assert!(
                    moved.unwrap_err().contains("made public or invite-only"),
                    "move to {to}"
                );
            }
        }
        // Once the days are over, it may move again.
        sqlx::query("UPDATE channels SET moves_since = moves_since - ? WHERE room_id = ?")
            .bind(NAME_MOVE_DAYS * 86400)
            .bind(&at)
            .execute(&db.pool)
            .await
            .unwrap();
        let moved = try_move(&db, &at, "q2", None, &state).await;
        assert_eq!(moved, Ok(false));
    }

    /// What is not there for the accounts of other servers: a channel
    /// on this server only, the room one moved away from, and a room
    /// the server has nothing of.
    #[tokio::test]
    async fn rooms_hidden_from_other_servers() {
        use hermod_proto::Reach;
        let db = Db::open_in_memory().await.unwrap();
        local_owner(&db).await;
        let state = new_channel_state(1);
        let room = |name: &str, reach| hermod_proto::channel_room_id(name, "example.org", reach);
        for (name, reach) in [
            ("Den", Reach::Local),
            ("Shed", Reach::Local),
            ("Hall", Reach::Federated),
        ] {
            db.create_channel(name, "example.org", Some(&state), None, reach)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            db.create_room(&room(name, reach), &[1], &[1], &[], false, None)
                .await
                .unwrap()
                .unwrap();
        }
        db.create_room("plain", &[1], &[1], &[], true, None)
            .await
            .unwrap()
            .unwrap();
        // Shed is made invite-only: the room it had says where it went.
        assert_eq!(
            try_move(&db, &room("Shed", Reach::Local), "p0", None, &state).await,
            Ok(false)
        );
        for (room, hidden) in [
            (room("Den", Reach::Local), true),
            (room("Shed", Reach::Local), true),
            ("p0".to_string(), true),
            ("nothing".to_string(), true),
            (room("Den", Reach::Federated), true),
            (room("Hall", Reach::Federated), false),
            ("plain".to_string(), false),
        ] {
            assert_eq!(
                db.hidden_from_other_servers(&room).await.unwrap(),
                hidden,
                "{room}"
            );
        }
    }

    #[tokio::test]
    async fn public_creation_and_moves_preserve_private_rooms_even_with_the_same_key() {
        use hermod_e2ee::RoomKey;
        use hermod_proto::Reach;
        const HOST: &str = "example.org";
        for reach in [Reach::Local, Reach::Federated] {
            let db = Db::open_in_memory().await.unwrap();
            let kim = db.create_user("Kim", "kim password").await.unwrap();
            local_owner(&db).await;
            let state = new_channel_state(1);
            for name in ["Crew", "Club"] {
                let public = RoomKey::for_channel(name, HOST, reach);
                let private = RoomKey::from_bytes(public.to_bytes());
                let room = private.id();
                assert_ne!(room, public.id());
                assert_eq!(
                    db.create_private_channel(
                        HOST,
                        &private.auth_key(),
                        &state,
                        maker(kim.id),
                        reach
                    )
                    .await
                    .unwrap(),
                    Ok(true)
                );
                db.create_room(&room, &[1], &[1], &[], false, None)
                    .await
                    .unwrap()
                    .unwrap();
                db.store_text(&room, None, 1, 0, b"theirs").await.unwrap();
                db.add_welcome(&room, 0, b"theirs", false).await.unwrap();
                if name == "Crew" {
                    let made = db
                        .create_channel(name, HOST, None, None, reach)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    assert!(!made.took_over);
                } else {
                    let source = RoomKey::random();
                    assert_eq!(
                        db.create_private_channel(
                            HOST,
                            &source.auth_key(),
                            &state,
                            maker(kim.id),
                            reach
                        )
                        .await
                        .unwrap(),
                        Ok(true)
                    );
                    db.create_room(&source.id(), &[1], &[1], &[], false, None)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(
                        try_move(&db, &source.id(), &public.id(), Some(name), &state).await,
                        Ok(false)
                    );
                }
                assert_eq!(
                    db.channel_by_room(&public.id())
                        .await
                        .unwrap()
                        .unwrap()
                        .0
                        .as_deref(),
                    Some(name)
                );
                assert_eq!(
                    db.channel_by_room(&room).await.unwrap(),
                    Some((None, Some(state.clone())))
                );
                assert!(db.room(&room).await.unwrap().is_some());
                assert_eq!(db.welcomes(&room).await.unwrap().len(), 1);
            }
            assert_eq!(db.rooms_with_items().await.unwrap().len(), 2);
            assert_eq!(db.count_private_channels().await.unwrap(), 2);
            let club = RoomKey::for_channel("Club", HOST, reach);
            let occupied = RoomKey::for_channel("Other", HOST, reach);
            db.create_room(&occupied.id(), &[1], &[1], &[], true, None)
                .await
                .unwrap()
                .unwrap();
            assert!(
                try_move(&db, &club.id(), &occupied.id(), Some("Other"), &state)
                    .await
                    .is_err()
            );
            assert!(db.room(&occupied.id()).await.unwrap().is_some());
            assert!(
                try_move(
                    &db,
                    &club.id(),
                    &RoomKey::for_channel("Crew", HOST, reach).id(),
                    Some("Crew"),
                    &state
                )
                .await
                .is_err()
            );
        }
    }
    #[tokio::test]
    async fn transactions_that_read_first_do_not_fail_when_busy() {
        // Many connections making channels at once: each reads before it
        // writes, which in a deferred transaction can fail outright.
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open_with_backup(&dir.path().join("hermod.db"), 8, true)
            .await
            .unwrap();
        let made = futures_util::future::join_all((0..64).map(|i| {
            let db = db.clone();
            async move {
                db.create_channel(
                    &format!("C{i}"),
                    "example.org",
                    None,
                    None,
                    hermod_proto::Reach::Local,
                )
                .await
            }
        }))
        .await;
        for made in made {
            assert!(made.unwrap().unwrap().is_some());
        }
        assert_eq!(db.list_channels().await.unwrap().len(), 64);
    }
}
