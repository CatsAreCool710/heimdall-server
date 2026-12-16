-- Each account's read marks: how far it has read and heard each
-- conversation, sealed with a key only its devices have. Kept apart from
-- the vault, so marking something read does not rewrite the lists. The
-- server sees their size and when they were saved, nothing else.
CREATE TABLE read_marks (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    data    BLOB NOT NULL,
    at      INTEGER NOT NULL
);
