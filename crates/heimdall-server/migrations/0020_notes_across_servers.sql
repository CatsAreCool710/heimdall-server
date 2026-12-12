-- Notes and lookups across servers, and each account's block list.

-- For a note left by another server: that server's domain, so its notes
-- can go when the operator blocks it. Null for a note left here.
ALTER TABLE inbox ADD COLUMN origin TEXT;

-- The people (kind 'person', value name@domain as addresses are
-- compared) and the servers (kind 'domain') an account takes no notes
-- from.
CREATE TABLE account_blocks (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL CHECK (kind IN ('person', 'domain')),
    value   TEXT NOT NULL,
    at      INTEGER NOT NULL,
    PRIMARY KEY (user_id, kind, value)
) WITHOUT ROWID;

-- What other servers publish of the accounts looked up on them: answers
-- are reused for a few minutes, and the newest signed device list seen of
-- each account is remembered, so an older one is never handed out. It
-- does not say who looked.
CREATE TABLE federation_directory (
    -- name@domain, as addresses are compared.
    address      TEXT PRIMARY KEY,
    domain       TEXT NOT NULL,
    -- The newest answer that had an account (JSON), the identity key it
    -- carried and the version of the device list that key signed.
    entry        TEXT,
    identity_key BLOB,
    list_version INTEGER NOT NULL DEFAULT 0,
    -- Whether the last answer had an account.
    present      INTEGER NOT NULL DEFAULT 0,
    -- When the other server last answered, and when someone here last
    -- asked.
    fetched_at   INTEGER NOT NULL,
    asked_at     INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX federation_directory_by_domain ON federation_directory(domain);
