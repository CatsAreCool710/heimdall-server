-- Active exclusions and a device-specific queue are separate from the
-- expiring sealed checkpoint. A generation change erases both.
CREATE TABLE restart_access (
    room TEXT PRIMARY KEY REFERENCES public_heads(room) ON DELETE CASCADE,
    previous BLOB UNIQUE NOT NULL,
    authority BLOB NOT NULL
);
CREATE TABLE restart_holdings (
    room TEXT NOT NULL REFERENCES restart_access(room) ON DELETE CASCADE,
    holding BLOB NOT NULL,
    PRIMARY KEY(room,holding)
);
CREATE TABLE restart_exclusions (
    room TEXT NOT NULL REFERENCES restart_access(room) ON DELETE CASCADE,
    fingerprint BLOB NOT NULL,
    PRIMARY KEY(room,fingerprint)
);
CREATE TABLE restart_headers (
    room TEXT PRIMARY KEY REFERENCES restart_access(room) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK(epoch=1),
    headers BLOB NOT NULL,
    snapshot BLOB NOT NULL,
    FOREIGN KEY(room,epoch) REFERENCES group_replay(room,epoch) ON DELETE CASCADE
);
CREATE TABLE restart_requests (
    room TEXT NOT NULL REFERENCES restart_access(room) ON DELETE CASCADE,
    recipient BLOB NOT NULL,
    digest BLOB NOT NULL UNIQUE,
    request BLOB NOT NULL,
    expires INTEGER NOT NULL,
    grant_record BLOB,
    PRIMARY KEY(room,recipient)
);
CREATE INDEX restart_expiry ON restart_requests(expires);
