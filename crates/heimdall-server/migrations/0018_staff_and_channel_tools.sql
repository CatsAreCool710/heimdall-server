-- Server moderators: staff below admins, who handle reports and channels.
-- An account's role is owner if `owner`, else admin if `admin`, else
-- moderator if this.
ALTER TABLE users ADD COLUMN moderator INTEGER NOT NULL DEFAULT 0;

-- Who made each channel, for the owners' limit on channels per account.
-- Channels from before this have none.
ALTER TABLE channels ADD COLUMN created_by INTEGER REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX channels_by_maker ON channels(created_by);

-- Accounts that opened a channel lately: its members, for the owners'
-- limit on members per channel and for staff's list of channels. Only the
-- last time is kept, and only for a while (the sweep forgets old ones).
CREATE TABLE channel_members (
    room      TEXT NOT NULL,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    last_open INTEGER NOT NULL,
    PRIMARY KEY (room, user_id)
) WITHOUT ROWID;

-- Accounts the server's moderators keep out of a channel.
CREATE TABLE channel_removals (
    room    TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at      INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (room, user_id)
) WITHOUT ROWID;

-- Public channel names nobody may make, by their comparison key
-- (heimdall_proto::channel_key), with the name as an admin typed it.
CREATE TABLE blocked_names (
    name_key TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    at       INTEGER NOT NULL DEFAULT (unixepoch())
) WITHOUT ROWID;

-- What people told the server's moderators, kept until one dismisses it.
CREATE TABLE reports (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    from_address TEXT NOT NULL,
    about   TEXT NOT NULL,
    room    TEXT,
    channel TEXT,
    reason  TEXT NOT NULL,
    quoted  TEXT,
    at      INTEGER NOT NULL DEFAULT (unixepoch())
);
