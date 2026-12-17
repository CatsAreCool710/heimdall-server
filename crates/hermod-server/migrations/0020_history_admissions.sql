-- Only a fresh, accepted self-join opens a window for a hand-off.
-- An update of the same leaf does not restart this window.
ALTER TABLE group_admissions ADD COLUMN history_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE history_handoffs ADD COLUMN admission BLOB;
CREATE INDEX history_by_due ON history_handoffs(room,due);
CREATE INDEX history_by_bundle ON history_handoffs(room,handed);

-- Deleting or replacing a leaf withdraws its unanswered requests and
-- undelivered bundles too. The same device may come back in a new leaf.
CREATE TRIGGER withdraw_history AFTER DELETE ON group_admissions BEGIN
    DELETE FROM history_handoffs WHERE room=OLD.room AND admission=OLD.admission;
END;
CREATE TRIGGER forget_handoff AFTER DELETE ON history_handoffs BEGIN
    DELETE FROM room_dues WHERE room=OLD.room AND id=OLD.due;
    DELETE FROM history_bundles WHERE room=OLD.room AND due IN (OLD.due, OLD.handed);
END;
