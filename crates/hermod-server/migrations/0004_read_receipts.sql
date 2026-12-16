-- Read receipts in contact conversations: the newest each account sent
-- in each room, in place of the one before, for the other account's
-- devices that were not connected. Sealed for the room's members: the
-- server sees when each came and its size, nothing of what it says.
CREATE TABLE read_receipts (
    room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    epoch   INTEGER NOT NULL,
    data    BLOB NOT NULL,
    at      INTEGER NOT NULL,
    PRIMARY KEY (room_id, user_id)
);
