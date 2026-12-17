-- Each accepted group change has one result. Persist its epoch without
-- relying on the JSON layout of the Rust wire types. A rejection or
-- ownership command has a time limit independent of advancing the tree.
ALTER TABLE group_attempts ADD COLUMN committed_epoch INTEGER
    CHECK (committed_epoch IS NULL OR committed_epoch > 0);
CREATE INDEX committed_attempts ON group_attempts(room,committed_epoch)
    WHERE committed_epoch IS NOT NULL;

-- A normal move transfers the surviving suffix to the read-only
-- archive in the same transaction. Keep those receipts until it expires.
CREATE TRIGGER forget_commit_result AFTER DELETE ON group_replay
WHEN NOT EXISTS (
    SELECT 1 FROM move_changes WHERE room=OLD.room AND epoch=OLD.epoch
)
BEGIN
    DELETE FROM group_attempts WHERE room=OLD.room AND committed_epoch=OLD.epoch;
END;
CREATE TRIGGER forget_move_result AFTER DELETE ON move_changes BEGIN
    DELETE FROM group_attempts WHERE room=OLD.room AND committed_epoch=OLD.epoch;
END;
