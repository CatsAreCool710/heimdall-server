-- Text messages and voice turns kept for a while, sealed: the server cannot
-- open them. One sequence per room numbers both, so a device asks for what
-- came after the last it has.
CREATE TABLE room_seq (
    room TEXT PRIMARY KEY,
    next INTEGER NOT NULL
);

CREATE TABLE room_items (
    room TEXT NOT NULL,
    seq INTEGER NOT NULL,
    at INTEGER NOT NULL,
    -- 0: a text message; 1: a voice turn.
    kind INTEGER NOT NULL,
    -- The account that posted it, so its poster may delete it.
    poster INTEGER,
    -- A text message, or a turn's sealed talk note.
    data BLOB NOT NULL,
    -- A turn's frames, each with a 4-byte big-endian length in front.
    frames BLOB,
    -- The group epoch when the turn started.
    epoch INTEGER NOT NULL DEFAULT 0,
    millis INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL,
    PRIMARY KEY (room, seq)
) WITHOUT ROWID;

CREATE INDEX room_items_at ON room_items (kind, at);

-- How much of a contact conversation's history each person wants kept;
-- the lowest holds.
CREATE TABLE room_retention (
    room TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text_days INTEGER NOT NULL,
    text_count INTEGER NOT NULL,
    voice_hours INTEGER NOT NULL,
    voice_count INTEGER NOT NULL,
    PRIMARY KEY (room, user_id)
);

-- What each person wants their server to keep for them ("keep for me").
ALTER TABLE users ADD COLUMN keep TEXT;

-- From the server's admins to everyone. Not end-to-end encrypted.
CREATE TABLE announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    text TEXT NOT NULL,
    expires INTEGER NOT NULL
);

-- The newest announcement each account was given.
ALTER TABLE users ADD COLUMN last_announcement INTEGER NOT NULL DEFAULT 0;
