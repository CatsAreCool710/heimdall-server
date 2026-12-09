-- The first schema. Never edit a migration once it is released: add a new
-- one with `sqlx migrate add NAME` (see CONTRIBUTING.md).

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
