-- Remember only rooms already followed at upgrade. Ordinary cache
-- eviction and closure both remove their lookup authority.
CREATE TABLE adoption_follows (
    room TEXT NOT NULL,
    hub TEXT NOT NULL,
    PRIMARY KEY(room,hub),
    FOREIGN KEY(room,hub) REFERENCES hub_rooms(room,hub) ON DELETE CASCADE
) WITHOUT ROWID;
INSERT INTO adoption_follows SELECT room,hub FROM hub_rooms;
INSERT OR IGNORE INTO adoption_lifetimes
    SELECT incarnation FROM account_lifetimes
    WHERE EXISTS(SELECT 1 FROM adoption_follows);

-- The verified home response identifies one account in one frozen
-- generation. Recheck the signed directory or ending before adoption.
CREATE TABLE adoption_bindings (
    room TEXT NOT NULL REFERENCES room_generations(room) ON DELETE CASCADE,
    address TEXT NOT NULL,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    lifetime BLOB NOT NULL CHECK(length(lifetime)=16),
    PRIMARY KEY(room,address,identity)
) WITHOUT ROWID;
CREATE TRIGGER finish_adoption AFTER UPDATE OF phase ON room_generations
WHEN OLD.phase='awaiting' AND NEW.phase<>'awaiting'
BEGIN
    DELETE FROM adoption_bindings WHERE room=OLD.room;
END;

-- A terminal statement may be the first proof from the member's home.
-- There is then no independent directory digest for a delisting.
CREATE TABLE verified_endings (
    lifetime BLOB NOT NULL CHECK(length(lifetime)=16),
    identity BLOB NOT NULL CHECK(length(identity)=32),
    address TEXT NOT NULL,
    home TEXT NOT NULL,
    generation INTEGER NOT NULL,
    event BLOB NOT NULL,
    signed BLOB NOT NULL,
    closed INTEGER NOT NULL CHECK(closed IN (0,1)),
    final_list BLOB CHECK(final_list IS NULL OR length(final_list)=32),
    recorded INTEGER NOT NULL,
    PRIMARY KEY(lifetime,identity),
    UNIQUE(home,event),
    FOREIGN KEY(home,generation) REFERENCES control_history(host,generation)
) WITHOUT ROWID;
INSERT INTO verified_endings SELECT lifetime,identity,address,home,generation,
    event,signed,closed,final_list,recorded FROM remote_endings;
DROP TABLE remote_endings;
ALTER TABLE verified_endings RENAME TO remote_endings;
