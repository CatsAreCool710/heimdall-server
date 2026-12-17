-- Bind one-time cleanup to creations already here before the v4 service
-- starts. An offline command can run migrations before reconciliation.
CREATE TABLE pending_room_kinds (
    creation BLOB PRIMARY KEY NOT NULL REFERENCES authority_heads(creation) ON DELETE CASCADE,
    room TEXT NOT NULL,
    name TEXT,
    local INTEGER NOT NULL
);
INSERT INTO pending_room_kinds
    SELECT h.creation,c.room_id,c.name,c.local FROM channels c
    JOIN authority_heads h ON h.channel=c.id
    LEFT JOIN room_generations g ON g.room=c.room_id
    WHERE h.host IS NULL AND (g.phase IS NULL OR g.phase='awaiting');

-- Keep the names from that same instant, even if checking a roster
-- closes a channel first. Never look for matches against later names.
CREATE TABLE old_public_names (name TEXT PRIMARY KEY NOT NULL);
INSERT INTO old_public_names
    SELECT name FROM channels WHERE name IS NOT NULL
    UNION SELECT name FROM channel_listings
    UNION SELECT name FROM blocked_names
    UNION SELECT name FROM public_deletions;
