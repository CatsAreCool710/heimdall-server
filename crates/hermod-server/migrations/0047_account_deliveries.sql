-- Replace the transient follower queue. Old dues lack an account
-- lifetime. Recheck the signed directory at binding and adoption.
DROP TABLE hub_dues;
DELETE FROM room_dues WHERE CASE WHEN json_valid(due)
    THEN json_type(due,'$.devices')='object' END;

ALTER TABLE control_outbox ADD COLUMN list_lifetime BLOB;
ALTER TABLE control_outbox ADD COLUMN list_identity BLOB;
ALTER TABLE control_outbox ADD COLUMN retry_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE control_outbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX current_list_delivery
    ON control_outbox(destination,list_lifetime,list_identity)
    WHERE list_lifetime IS NOT NULL;
CREATE INDEX due_control ON control_outbox(retry_at,sequence);
CREATE INDEX receipt_age ON control_receipts(recorded);

-- A historical key identifies the signer of an existing event.
-- A revoked key must never be relearned through replay.
CREATE TABLE control_revocations (
    host TEXT NOT NULL,
    key_id TEXT NOT NULL,
    PRIMARY KEY(host,key_id)
) WITHOUT ROWID;

-- Import only terminal facts about a known account at another home.
-- Independent of the cache of the current directory and of local users.
CREATE TABLE remote_endings (
    lifetime BLOB NOT NULL CHECK(length(lifetime)=16),
    identity BLOB NOT NULL CHECK(length(identity)=32),
    address TEXT NOT NULL,
    home TEXT NOT NULL,
    generation INTEGER NOT NULL,
    event BLOB NOT NULL,
    signed BLOB NOT NULL,
    closed INTEGER NOT NULL CHECK(closed IN (0,1)),
    final_list BLOB NOT NULL CHECK(length(final_list)=32),
    recorded INTEGER NOT NULL,
    PRIMARY KEY(lifetime,identity),
    UNIQUE(home,event),
    FOREIGN KEY(home,generation) REFERENCES control_history(host,generation)
) WITHOUT ROWID;
