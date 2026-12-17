-- A retired generation has no live key material. Its floor survives
-- deletion of rooms, history, channel names and transient work.
CREATE TABLE room_generations (
    room TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL CHECK(generation>0),
    revision INTEGER NOT NULL CHECK(revision>0),
    phase TEXT NOT NULL CHECK(phase IN ('awaiting','active','retired','ended','moved')),
    cutover INTEGER,
    opened INTEGER,
    epoch INTEGER NOT NULL CHECK(epoch>=0),
    UNIQUE(room,generation),
    CHECK(phase!='awaiting' OR cutover IS NOT NULL)
);
INSERT INTO room_generations(room,generation,revision,phase,cutover,epoch)
    SELECT id,1,1,CASE WHEN EXISTS(SELECT 1 FROM moved_rooms WHERE room=id)
        THEN 'moved' ELSE 'awaiting' END,unixepoch(),epoch FROM rooms;
CREATE INDEX awaiting_deadline ON room_generations(cutover)
    WHERE phase='awaiting' AND opened IS NULL;
-- The frozen head stays sealed. Never forward or replay pre-cutover
-- changes. Preserve unresolved causes until the tree can be verified.
DELETE FROM room_commits WHERE room_id IN (SELECT room FROM room_generations WHERE phase='awaiting');

-- The public tree itself lives in OpenMLS storage. These are the signed
-- anchors and Hermod application data needed to reopen and verify it.
CREATE TABLE public_heads (
    room TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL,
    mls_group BLOB NOT NULL UNIQUE,
    position BLOB NOT NULL,
    signed_head BLOB NOT NULL,
    proposer BLOB NOT NULL,
    snapshot BLOB NOT NULL UNIQUE,
    sealed_info BLOB NOT NULL,
    FOREIGN KEY(room,generation) REFERENCES room_generations(room,generation)
);
CREATE TABLE group_admissions (
    room TEXT NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    leaf INTEGER NOT NULL,
    address TEXT NOT NULL,
    lifetime BLOB NOT NULL,
    device TEXT NOT NULL,
    admission BLOB NOT NULL,
    idle_since INTEGER NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(room,leaf),
    UNIQUE(room,lifetime,device)
);
CREATE INDEX affected_accounts ON group_admissions(address,lifetime);
CREATE TABLE group_replay (
    room TEXT NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    change BLOB NOT NULL,
    evidence BLOB NOT NULL,
    PRIMARY KEY(room,epoch)
);
CREATE TABLE group_attempts (
    room TEXT NOT NULL,
    generation INTEGER NOT NULL,
    attempt BLOB NOT NULL,
    actor BLOB NOT NULL,
    digest BLOB NOT NULL,
    result BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY(room,generation,attempt),
    FOREIGN KEY(room,generation) REFERENCES room_generations(room,generation)
);
CREATE TABLE group_uploads (
    room TEXT NOT NULL,
    actor BLOB NOT NULL,
    attempt BLOB NOT NULL,
    scope BLOB NOT NULL,
    expires INTEGER NOT NULL,
    PRIMARY KEY(room,actor)
);
CREATE INDEX upload_deadline ON group_uploads(expires);
CREATE TABLE group_parts (
    room TEXT NOT NULL,
    actor BLOB NOT NULL,
    object TEXT NOT NULL,
    part INTEGER NOT NULL,
    manifest BLOB NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY(room,actor,object,part),
    FOREIGN KEY(room,actor) REFERENCES group_uploads(room,actor) ON DELETE CASCADE
);
-- A clear export is never retained as replay evidence. Interrupted
-- uploads are retired at restart. A new attempt needs fresh proof.
CREATE TABLE group_batches (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    batch BLOB NOT NULL,
    revision INTEGER NOT NULL,
    state BLOB NOT NULL,
    backing BLOB NOT NULL,
    nominee BLOB,
    deadline INTEGER
);
CREATE TABLE removal_causes (
    room TEXT NOT NULL,
    digest BLOB NOT NULL,
    cause BLOB NOT NULL,
    source BLOB NOT NULL,
    withheld INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(room,digest)
);
CREATE TABLE removal_holds (
    room TEXT NOT NULL,
    digest BLOB NOT NULL,
    refusal BLOB NOT NULL,
    reporter BLOB NOT NULL,
    PRIMARY KEY(room,digest,reporter),
    FOREIGN KEY(room,digest) REFERENCES removal_causes(room,digest) ON DELETE CASCADE
);
