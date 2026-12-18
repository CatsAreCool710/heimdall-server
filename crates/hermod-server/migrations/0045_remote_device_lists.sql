-- A link supplies a login, never a session. Keep the independently
-- checked directory high water mark through a reconnect or cache miss.
CREATE TABLE remote_device_lists (
    lifetime BLOB PRIMARY KEY NOT NULL CHECK(length(lifetime)=16),
    address TEXT NOT NULL UNIQUE,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    version INTEGER NOT NULL CHECK(version>0),
    signed BLOB NOT NULL,
    checked_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX remote_list_age ON remote_device_lists(checked_at);
ALTER TABLE remote_members ADD COLUMN rooms_day INTEGER NOT NULL DEFAULT 0;
ALTER TABLE remote_members ADD COLUMN rooms_today INTEGER NOT NULL DEFAULT 0;
