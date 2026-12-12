-- Join tickets: what lets a new member into an invite-only channel,
-- with its key. Only the hash of a ticket is kept, never the ticket.
CREATE TABLE join_tickets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    room         TEXT NOT NULL,
    hash         BLOB NOT NULL,
    -- The address of the account that made it.
    maker        TEXT NOT NULL,
    label        TEXT,
    created_at   INTEGER NOT NULL,
    -- When it ends, if it ends.
    expires_at   INTEGER,
    -- How many more accounts it lets in, if it has a number.
    uses_left    INTEGER,
    used         INTEGER NOT NULL DEFAULT 0,
    last_used_at INTEGER
);
CREATE INDEX join_tickets_by_room ON join_tickets(room);
