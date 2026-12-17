-- Retain no room keys, membership or messages. A moved room is only a
-- lookup until its channel actually ends. The creation outlives a name.
CREATE TABLE channel_retirements (
    lookup BLOB NOT NULL CHECK(length(lookup)=32),
    host TEXT NOT NULL,
    creation BLOB NOT NULL CHECK(length(creation)=16),
    origin BLOB NOT NULL CHECK(length(origin)=32),
    generation INTEGER NOT NULL CHECK(generation>0),
    group_digest BLOB CHECK(length(group_digest)=32),
    local INTEGER NOT NULL,
    ended INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(lookup,host,creation,generation)
);
CREATE INDEX retirement_by_creation ON channel_retirements(creation) WHERE ended=0;
