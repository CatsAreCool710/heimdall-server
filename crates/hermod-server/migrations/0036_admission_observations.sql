-- Keep an independent upper bound on arrival for a leaf observed at
-- adoption. Deleting the admission also deletes this observation.
ALTER TABLE group_admissions ADD COLUMN observed_epoch INTEGER CHECK(observed_epoch>=0);

-- Pending pre-upgrade kicks lack an authenticated roster at the action
-- and a record of uninterrupted occupancy. Apply the standing rule
-- only to the original channel awaiting its first adoption.
INSERT OR IGNORE INTO pending_old_deletions(creation,room,generation)
    SELECT h.creation,c.room_id,g.generation
    FROM channels c JOIN authority_heads h ON h.channel=c.id
    JOIN pending_room_kinds k ON k.creation=h.creation AND k.room=c.room_id
    JOIN room_generations g ON g.room=c.room_id
    WHERE g.phase='awaiting' AND g.generation=1
      AND NOT EXISTS (SELECT 1 FROM public_heads WHERE room=c.room_id)
      AND EXISTS (
          SELECT 1 FROM room_dues d WHERE d.room=c.room_id
          AND CASE WHEN json_valid(d.due) THEN json_type(d.due,'$.kicked')='object' END
      );

-- A version counter conveys no ban. Adoption checks the effective
-- signed policy for each occupied leaf, even if no old request exists.
DELETE FROM room_dues WHERE CASE WHEN json_valid(due)
    THEN json_type(due,'$.banned')='object' END;
