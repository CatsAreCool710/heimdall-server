-- Invite-only channels their owners put on the server's public list.
-- The server knows such a channel's name and description, and nothing
-- else new: its key stays unknown to it.
CREATE TABLE channel_listings (
    -- The channel's room.
    room        TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    -- The room a public channel of this name would have: what says two
    -- names are the same, however they are written.
    name_room   TEXT NOT NULL UNIQUE,
    description TEXT,
    -- The address of the owner who listed it.
    listed_by   TEXT NOT NULL,
    listed_at   INTEGER NOT NULL
);

-- Requests to join a listed channel that wait for its admins, and for a
-- day after one was dealt with, that it was.
CREATE TABLE join_requests (
    room       TEXT NOT NULL,
    -- The asker's address, as addresses are compared.
    asker      TEXT NOT NULL,
    -- The asker's address, as it is written.
    address    TEXT NOT NULL,
    at         INTEGER NOT NULL,
    -- When one of the channel's admins dealt with it, if one did. The
    -- server is not told how.
    handled_at INTEGER,
    PRIMARY KEY (room, asker)
);
