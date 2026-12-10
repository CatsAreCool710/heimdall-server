-- Whether a room a channel moved away from keeps its name from being taken
-- (see Db::move_channel). Rows kept before this was recorded keep holding
-- it, as they did.
ALTER TABLE moved_rooms ADD COLUMN holds_name INTEGER NOT NULL DEFAULT 1;

-- Each channel's moves to or from a public name: how many since when (a
-- Unix time), so moves cannot be used to churn through names. Counts, not
-- who made them.
ALTER TABLE channels ADD COLUMN moves_made INTEGER NOT NULL DEFAULT 0;
ALTER TABLE channels ADD COLUMN moves_since INTEGER NOT NULL DEFAULT 0;

-- A channel's welcome message may now be kept as a few copies for one
-- epoch, from different members, since the server cannot tell which one
-- the rules pin (see Db::add_welcome). The table is made again without
-- the one-per-room key, with its rows.
CREATE TABLE room_welcome_new (
    id    INTEGER PRIMARY KEY,
    room  TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    data  BLOB NOT NULL
);
INSERT INTO room_welcome_new (room, epoch, data)
    SELECT room, epoch, data FROM room_welcome;
DROP TABLE room_welcome;
ALTER TABLE room_welcome_new RENAME TO room_welcome;
CREATE INDEX room_welcome_by_room ON room_welcome(room);
