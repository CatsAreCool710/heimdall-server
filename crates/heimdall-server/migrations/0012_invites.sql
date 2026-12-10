-- Server invitations: codes that let someone sign up even when sign-ups
-- are closed or need approval. Only a hash of each code is kept, and
-- nothing records who signed up with which one.
CREATE TABLE invites (
    id         INTEGER PRIMARY KEY,
    hash       BLOB NOT NULL UNIQUE,
    -- Who made it; NULL for the server's command line.
    created_by INTEGER REFERENCES users(id) ON DELETE CASCADE,
    uses_left  INTEGER NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL
);
CREATE INDEX invites_by_creator ON invites(created_by);
