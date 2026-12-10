-- Rooms channels moved away from: kept for a while only to say where each
-- went. `data` is the move note, sealed with the old room's keys of
-- `epoch`, which the server cannot read.
CREATE TABLE moved_rooms (
    room     TEXT PRIMARY KEY,
    new_room TEXT NOT NULL,
    epoch    INTEGER NOT NULL,
    data     BLOB NOT NULL,
    moved_at INTEGER NOT NULL
);
CREATE INDEX moved_rooms_by_new_room ON moved_rooms(new_room);
