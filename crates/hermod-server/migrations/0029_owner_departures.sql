-- A public Owner's signed relinquishment needs no server signature.
-- Replay it in the same control revision order as conditional closures.
CREATE TABLE owner_departures (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    decision BLOB NOT NULL UNIQUE CHECK(length(decision)=32),
    proof BLOB NOT NULL,
    continued_at INTEGER,
    PRIMARY KEY(channel,revision)
);
CREATE INDEX pending_departures ON owner_departures(channel,revision)
    WHERE continued_at IS NULL;

-- No room or account routing handles survive retirement here.
CREATE TABLE owner_end_receipts (
    operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation)=32),
    decision BLOB NOT NULL CHECK(length(decision)=32),
    expires INTEGER NOT NULL
);
CREATE INDEX end_receipts_expire ON owner_end_receipts(expires);
