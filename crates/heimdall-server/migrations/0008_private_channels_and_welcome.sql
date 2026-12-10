-- Invite-only channels: kept as channels (admin key, rules, bans) with no
-- name, since their room comes from a random key and the server never
-- learns what they are called. SQLite cannot drop NOT NULL in place, so
-- the table is made again with its rows and index. UNIQUE still holds for
-- names; rows with no name do not clash.
CREATE TABLE channels_new (
    id         INTEGER PRIMARY KEY,
    name       TEXT UNIQUE COLLATE NOCASE,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    state      TEXT,
    room_id    TEXT
);
INSERT INTO channels_new (id, name, created_at, state, room_id)
    SELECT id, name, created_at, state, room_id FROM channels;
DROP TABLE channels;
ALTER TABLE channels_new RENAME TO channels;
CREATE INDEX channels_by_room ON channels(room_id);

-- Each channel's welcome message, sealed with its group's keys of `epoch`:
-- the server keeps the newest copy but cannot read it.
CREATE TABLE room_welcome (
    room  TEXT PRIMARY KEY,
    epoch INTEGER NOT NULL,
    data  BLOB NOT NULL
);
