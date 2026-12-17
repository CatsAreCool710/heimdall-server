-- Staff may name only the current public incarnation. A change of room,
-- reach or classification retires every outstanding form and case grant.
CREATE TABLE channel_controls (
    channel INTEGER PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    reference BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    revision INTEGER NOT NULL DEFAULT 1,
    suspension_case TEXT UNIQUE
);
INSERT INTO channel_controls(channel) SELECT id FROM channels;
CREATE TRIGGER staff_binding AFTER INSERT ON channels BEGIN
    INSERT INTO channel_controls(channel) VALUES(NEW.id);
END;

-- A filed case needs retained admission evidence. A watch or an open
-- count alone has no authority. Old reports remain available for review.
CREATE TABLE private_cases (
    report TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE
);
CREATE TRIGGER expire_case AFTER UPDATE OF state ON reports
WHEN NEW.state != 'open' BEGIN
    DELETE FROM private_cases WHERE report = NEW.id;
END;
CREATE TRIGGER channel_rebound AFTER UPDATE OF name, room_id, local ON channels
WHEN NEW.name IS NOT OLD.name OR NEW.room_id != OLD.room_id OR NEW.local != OLD.local BEGIN
    UPDATE channel_controls SET reference = randomblob(16), revision = revision + 1 WHERE channel = NEW.id;
    DELETE FROM private_cases WHERE channel = NEW.id;
END;
CREATE TRIGGER channel_revision AFTER UPDATE OF suspended_at, members_most, state ON channels
WHEN NEW.suspended_at != OLD.suspended_at OR NEW.members_most IS NOT OLD.members_most OR NEW.state IS NOT OLD.state BEGIN
    UPDATE channel_controls SET revision = revision + 1 WHERE channel = NEW.id;
END;

-- A retry can succeed only for the same request and actor. Erasing the
-- audit record erases its receipt. Keep no permanent room identifier.
ALTER TABLE admin_actions ADD COLUMN operation TEXT;
ALTER TABLE admin_actions ADD COLUMN request_digest BLOB;
CREATE UNIQUE INDEX staff_operation ON admin_actions(operation) WHERE operation IS NOT NULL;
