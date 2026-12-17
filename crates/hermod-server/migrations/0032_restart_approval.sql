-- No clear starting export or room secret survives review.
CREATE TABLE restart_reviews (
    frozen BLOB NOT NULL REFERENCES restart_views(frozen) ON DELETE CASCADE,
    request BLOB NOT NULL UNIQUE,
    actor BLOB NOT NULL,
    review BLOB NOT NULL,
    approval BLOB,
    PRIMARY KEY(frozen,actor)
);
CREATE TABLE restart_receipts (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    generation INTEGER NOT NULL,
    attempt BLOB NOT NULL,
    result BLOB NOT NULL,
    PRIMARY KEY(channel,generation)
);
CREATE TABLE restart_evidence (
    room TEXT NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    object BLOB NOT NULL,
    sealed BLOB NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch=1),
    PRIMARY KEY(room,object),
    FOREIGN KEY(room,epoch) REFERENCES group_replay(room,epoch) ON DELETE CASCADE
);
