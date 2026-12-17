-- Coalesce reports across restarts. Any change to the requested
-- snapshot invalidates the old request, even within one epoch.
CREATE TABLE group_repairs (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    snapshot BLOB NOT NULL,
    requested INTEGER NOT NULL
);
CREATE TRIGGER retire_repair AFTER UPDATE OF snapshot ON public_heads
WHEN NEW.snapshot != OLD.snapshot BEGIN
    DELETE FROM group_repairs WHERE room=NEW.room;
END;
