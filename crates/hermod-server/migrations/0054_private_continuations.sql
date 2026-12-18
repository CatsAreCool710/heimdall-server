-- Keep the two independently verifiable signatures with the original
-- designation. They follow the same deletion and withdrawal rules.
ALTER TABLE channel_designations ADD COLUMN conditional_transfer BLOB;
ALTER TABLE channel_designations ADD COLUMN countersignature BLOB;

-- Index only executed private continuations. The signed old state and
-- link already live in ownership_changes. The room can change later.
CREATE TABLE private_continuations (
    channel INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    room TEXT NOT NULL,
    first_index INTEGER NOT NULL,
    last_index INTEGER NOT NULL,
    PRIMARY KEY(channel, revision),
    FOREIGN KEY(channel, revision) REFERENCES ownership_changes(channel, revision) ON DELETE CASCADE,
    CHECK(first_index > 0 AND first_index <= last_index)
);
CREATE INDEX private_continuation_by_pin ON private_continuations(channel, last_index);
