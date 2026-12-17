-- Retain the evidence behind the effective roster until an Owner signs
-- a continuation. Keep the signed link for members pinned before it.
-- These records are private authority data, never staff audit fields.
CREATE TABLE conditional_roles (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    decision BLOB NOT NULL UNIQUE CHECK(length(decision)=32),
    signer TEXT NOT NULL REFERENCES signing_generations(key_id),
    proof BLOB NOT NULL,
    continued_at INTEGER,
    PRIMARY KEY(channel,revision)
);
CREATE INDEX unresolved_roles ON conditional_roles(channel,revision)
    WHERE continued_at IS NULL;
