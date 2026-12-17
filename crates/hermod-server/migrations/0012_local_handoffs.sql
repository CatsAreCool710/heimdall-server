-- Signed continuity evidence for members. No peer account reservations.
CREATE TABLE ownership_changes (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    proof BLOB NOT NULL,
    PRIMARY KEY(channel,revision)
);
CREATE INDEX offers_by_candidate ON channel_designations(candidate,channel);
CREATE UNIQUE INDEX one_pending_offer ON channel_designations(holding)
    WHERE acceptance IS NULL;
