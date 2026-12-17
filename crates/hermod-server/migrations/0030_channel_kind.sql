-- Public renames release their old name. Private key changes never
-- acquire a name. Enforce the same invariant for every database writer.
ALTER TABLE moved_rooms DROP COLUMN holds_name;

CREATE TRIGGER channel_kind_is_permanent BEFORE UPDATE OF name ON channels
WHEN (OLD.name IS NULL) != (NEW.name IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'A channel cannot change kind');
END;
