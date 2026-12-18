-- Bind to the new receipt's snapshot. A public restart reuses the
-- room id, so retiring the old headers must not cascade to new rows
-- sealed in the same transaction. The new headers exist by commit.
CREATE UNIQUE INDEX restart_snapshot ON restart_headers(room,snapshot);
CREATE TABLE retired_handshakes (
    room TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    previous BLOB NOT NULL CHECK(length(previous)=32),
    epoch INTEGER NOT NULL CHECK(epoch>0),
    last_epoch INTEGER NOT NULL CHECK(last_epoch>=epoch),
    accepted INTEGER NOT NULL,
    sealed BLOB NOT NULL,
    PRIMARY KEY(room,snapshot,previous),
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;
CREATE INDEX retired_handshake_age ON retired_handshakes(accepted);

CREATE TABLE retired_readers (
    room TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    admitted INTEGER NOT NULL CHECK(admitted>=0),
    PRIMARY KEY(room,snapshot,fingerprint),
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;
CREATE TRIGGER last_retired_handshake AFTER DELETE ON retired_handshakes
WHEN NOT EXISTS (SELECT 1 FROM retired_handshakes WHERE room=OLD.room AND snapshot=OLD.snapshot)
BEGIN
    DELETE FROM retired_readers WHERE room=OLD.room AND snapshot=OLD.snapshot;
END;
