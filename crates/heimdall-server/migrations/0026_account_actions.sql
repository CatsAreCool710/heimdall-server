-- What the server's staff do to accounts, short of disabling them.
--
-- A suspension keeps an account from logging in until a time, and lifts
-- by itself: `suspended_until` is that time, or 0. `suspended_reason`
-- is what the staff said, which the person is told.
ALTER TABLE users ADD COLUMN suspended_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN suspended_reason TEXT NOT NULL DEFAULT '';

-- An account kept out of public channels, wherever they are hosted.
ALTER TABLE users ADD COLUMN restricted INTEGER NOT NULL DEFAULT 0;

-- An account of another server kept out of the public channels this
-- server hosts. `address` is its full address, in lower case.
CREATE TABLE restricted_remote (
    address TEXT PRIMARY KEY,
    at      INTEGER NOT NULL
);

-- Warnings from the staff to one account that it has not been given
-- yet. A warning is deleted once one of the person's own apps has it.
-- The record of staff actions (`admin_actions`) keeps that it was sent.
CREATE TABLE warnings (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at      INTEGER NOT NULL,
    text    TEXT NOT NULL
);
CREATE INDEX warnings_by_user ON warnings (user_id, id);
