-- Disclosure follows one accepted private ticket. The original signed
-- facts stay in account_places. No second ticket, label or roster.
CREATE TABLE invitation_windows (
    channel INTEGER NOT NULL,
    address TEXT NOT NULL,
    room TEXT NOT NULL,
    anchor INTEGER NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch>0),
    accepted INTEGER NOT NULL,
    snapshot BLOB,
    last_epoch INTEGER,
    CHECK((snapshot IS NULL AND last_epoch IS NULL AND anchor=epoch)
        OR (snapshot IS NOT NULL AND last_epoch IS NOT NULL AND last_epoch>=epoch AND anchor=1)),
    PRIMARY KEY(channel,address),
    FOREIGN KEY(channel,address) REFERENCES account_places(channel,address) ON DELETE CASCADE,
    FOREIGN KEY(room,anchor) REFERENCES group_replay(room,epoch)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;
CREATE INDEX invitation_snapshot ON invitation_windows(room,snapshot);
CREATE INDEX invitation_anchors ON invitation_windows(room,anchor);
CREATE INDEX invitation_age ON invitation_windows(accepted);
CREATE TRIGGER replaced_invitation AFTER UPDATE OF place,identity,lifetime ON account_places
BEGIN
    DELETE FROM invitation_windows WHERE channel=OLD.channel AND address=OLD.address;
END;

-- A member may be present when a subsequent ticket is accepted
-- without any right to replay the handshake that admitted them.
-- Bind the disclosure limit to the windows, never to handshake rows.
CREATE TABLE invitation_readers (
    room TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    admitted INTEGER NOT NULL CHECK(admitted>=0),
    PRIMARY KEY(room,snapshot,fingerprint),
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;
CREATE TRIGGER expire_invitation_readers AFTER DELETE ON invitation_windows
WHEN OLD.snapshot IS NOT NULL
BEGIN
    DELETE FROM invitation_readers WHERE room=OLD.room AND snapshot=OLD.snapshot
        AND admitted>COALESCE((SELECT max(epoch) FROM invitation_windows
            WHERE room=OLD.room AND snapshot=OLD.snapshot),-1);
END;
