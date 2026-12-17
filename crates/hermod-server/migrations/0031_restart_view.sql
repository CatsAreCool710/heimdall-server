-- A frozen view belongs to one public head. Eligibility and every
-- signed source are rechecked under the writer before acceptance.
CREATE TABLE restart_views (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    frozen BLOB NOT NULL UNIQUE
);
CREATE TRIGGER invalidate_restart AFTER UPDATE OF snapshot ON public_heads
WHEN OLD.snapshot != NEW.snapshot BEGIN
    DELETE FROM restart_views WHERE room=OLD.room;
END;
