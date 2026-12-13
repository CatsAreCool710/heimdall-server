-- Guest passes: a join ticket can make whoever joins with it a member
-- for a time only.

-- How many seconds a guest pass gives from joining; NULL for a ticket
-- that is none.
ALTER TABLE join_tickets ADD COLUMN guest INTEGER;

-- When a guest's membership ends; NULL for a member whose time does
-- not end.
ALTER TABLE channel_members ADD COLUMN guest_until INTEGER;
CREATE INDEX channel_members_by_guest_until ON channel_members(guest_until)
    WHERE guest_until IS NOT NULL;

-- Channels whose guests left with the key: whether a move to a new key
-- is due, when the key last moved, and when the channel's admins were
-- last told.
CREATE TABLE guest_key_moves (
    room     TEXT PRIMARY KEY,
    due      INTEGER NOT NULL DEFAULT 0,
    moved_at INTEGER NOT NULL DEFAULT 0,
    told_at  INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
