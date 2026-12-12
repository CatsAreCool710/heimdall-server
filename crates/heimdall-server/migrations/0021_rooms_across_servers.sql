-- Rooms that people on several servers share.

-- Accounts on other servers with a room open here, by their address:
-- each gets a number, kept below zero wherever accounts are numbered, so
-- the limits and the lists that count this server's accounts count them
-- too.
CREATE TABLE remote_members (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL UNIQUE,
    seen_at INTEGER NOT NULL
);

-- The servers whose people opened a room this server hosts, and when
-- last: what the room keeps is sent to each.
CREATE TABLE room_followers (
    room    TEXT NOT NULL,
    domain  TEXT NOT NULL,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (room, domain)
) WITHOUT ROWID;
CREATE INDEX room_followers_by_domain ON room_followers(domain);

-- What waits to be sent to another server: sealed items of rooms this
-- server hosts, deleted when that server says it has them. `gap` marks
-- a note that items were dropped, which is kept longer.
CREATE TABLE federation_outbox (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    room   TEXT NOT NULL,
    at     INTEGER NOT NULL,
    gap    INTEGER NOT NULL DEFAULT 0,
    item   BLOB NOT NULL
);
CREATE INDEX federation_outbox_by_domain ON federation_outbox(domain, id);

-- Rooms other servers host that this server's people opened, and when
-- last. What such a room keeps here is filed under `ROOM@HUB` in
-- room_items, room_seq and room_retention.
CREATE TABLE hub_rooms (
    room      TEXT NOT NULL,
    hub       TEXT NOT NULL,
    opened_at INTEGER NOT NULL,
    PRIMARY KEY (room, hub)
) WITHOUT ROWID;
CREATE INDEX hub_rooms_by_hub ON hub_rooms(hub);

-- Times for which a hub says it dropped what it held for this server.
CREATE TABLE hub_gaps (
    room    TEXT NOT NULL,
    hub     TEXT NOT NULL,
    from_at INTEGER NOT NULL,
    to_at   INTEGER NOT NULL,
    PRIMARY KEY (room, hub, from_at)
) WITHOUT ROWID;

-- The last delivery this server has from each hub.
CREATE TABLE federation_hubs (
    domain  TEXT PRIMARY KEY,
    through INTEGER NOT NULL
) WITHOUT ROWID;

-- The hub's number for an item of a room another server hosts.
ALTER TABLE room_items ADD COLUMN hub_seq INTEGER;
CREATE INDEX room_items_by_hub_seq ON room_items(room, hub_seq) WHERE hub_seq IS NOT NULL;

-- History settings and channel members are kept for accounts on other
-- servers too, and for a hub's own setting (account 0), so they no
-- longer point at this server's accounts. A deleted account's go with
-- it all the same.
CREATE TABLE room_retention_new (
    room TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    text_days INTEGER NOT NULL,
    text_count INTEGER NOT NULL,
    voice_hours INTEGER NOT NULL,
    voice_count INTEGER NOT NULL,
    PRIMARY KEY (room, user_id)
);
INSERT INTO room_retention_new SELECT room, user_id, text_days, text_count, voice_hours, voice_count FROM room_retention;
DROP TABLE room_retention;
ALTER TABLE room_retention_new RENAME TO room_retention;

CREATE TABLE channel_members_new (
    room      TEXT NOT NULL,
    user_id   INTEGER NOT NULL,
    last_open INTEGER NOT NULL,
    PRIMARY KEY (room, user_id)
) WITHOUT ROWID;
INSERT INTO channel_members_new SELECT room, user_id, last_open FROM channel_members;
DROP TABLE channel_members;
ALTER TABLE channel_members_new RENAME TO channel_members;

CREATE TRIGGER users_leave_rooms AFTER DELETE ON users BEGIN
    DELETE FROM room_retention WHERE user_id = OLD.id;
    DELETE FROM channel_members WHERE user_id = OLD.id;
END;
