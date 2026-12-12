-- Federation: this server's signing keys, the servers it has talked to,
-- and the operator's own allow and block lists.

-- The Ed25519 keys this server signs requests to other servers with.
-- The newest one that is neither retired, revoked nor expired signs;
-- the others stay published until they expire, so what they signed just
-- before a change still checks out.
CREATE TABLE federation_keys (
    id         TEXT PRIMARY KEY,
    -- The Ed25519 seed. Never leaves the server.
    secret     BLOB NOT NULL,
    public     BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    -- When other servers stop accepting it.
    expires_at INTEGER NOT NULL,
    -- When it stopped signing, replaced by a newer key.
    retired_at INTEGER,
    -- When the operator revoked it; then it is listed as revoked.
    revoked_at INTEGER
);

-- The servers this one has talked to.
CREATE TABLE federation_peers (
    domain     TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    -- Its federation object as last fetched (JSON), and when.
    info       TEXT,
    fetched_at INTEGER NOT NULL DEFAULT 0,
    -- Traffic in the hour that started at `hour` (Unix hours): requests
    -- it sent here, requests sent to it, and its requests refused for
    -- being over a limit.
    hour       INTEGER NOT NULL DEFAULT 0,
    requests_in  INTEGER NOT NULL DEFAULT 0,
    requests_out INTEGER NOT NULL DEFAULT 0,
    refused      INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- Domains the operator allowed or blocked with the command line, beside
-- those in the config file.
CREATE TABLE federation_policy (
    domain TEXT PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block')),
    at     INTEGER NOT NULL
) WITHOUT ROWID;
