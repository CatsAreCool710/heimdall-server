-- A move has a longer redirect lifetime than its replay. Retire
-- OpenMLS and the full roster at the move. Keep just the unexpired
-- suffix and one scoped lookup digest per distinct final reader.
CREATE TABLE move_windows (
    -- Authorize against the live address before inserting the redirect
    -- in the same transaction. The foreign key holds at commit.
    room TEXT PRIMARY KEY REFERENCES moved_rooms(room) ON DELETE CASCADE
        DEFERRABLE INITIALLY DEFERRED,
    window BLOB NOT NULL
);
CREATE TABLE move_readers (
    room TEXT NOT NULL REFERENCES move_windows(room) ON DELETE CASCADE,
    reader BLOB NOT NULL,
    PRIMARY KEY(room,reader)
);
CREATE TABLE move_changes (
    room TEXT NOT NULL REFERENCES move_windows(room) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    change BLOB NOT NULL,
    evidence BLOB NOT NULL,
    PRIMARY KEY(room,epoch)
);
CREATE INDEX move_change_expiry ON move_changes(accepted);
CREATE TRIGGER finish_move_replay AFTER DELETE ON move_changes BEGIN
    DELETE FROM move_windows WHERE room=OLD.room AND NOT EXISTS (
        SELECT 1 FROM move_changes WHERE room=OLD.room
    );
END;
