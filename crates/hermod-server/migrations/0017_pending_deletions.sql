-- Freeze the affected creations exactly once, before the first service
-- startup. An offline account command may run the migrations first.
-- Never infer a deletion from the directory, a name or a server ban.
CREATE TABLE pending_old_deletions (
    creation BLOB PRIMARY KEY NOT NULL REFERENCES authority_heads(creation) ON DELETE CASCADE,
    room TEXT NOT NULL,
    generation INTEGER NOT NULL
);
INSERT INTO pending_old_deletions(creation,room,generation)
    SELECT h.creation,c.room_id,g.generation
    FROM channels c JOIN authority_heads h ON h.channel=c.id
    JOIN room_generations g ON g.room=c.room_id
    WHERE g.phase='awaiting' AND EXISTS (
        SELECT 1 FROM room_dues d WHERE d.room=c.room_id
        AND CASE WHEN json_valid(d.due)
            THEN json_extract(d.due,'$.closed.closure.kind')='deleted'
        END
    );
