-- A previous member's directory row cannot identify an MLS admission.
DROP TABLE channel_leavers;

-- An old idle scan requested observation only. Start observing the
-- signed device keys at adoption, with no inherited time credit.
DELETE FROM room_dues WHERE CASE WHEN json_valid(due)
    THEN json_type(due,'$.idle')='object' END;

-- A pending leaf-only departure cannot prove which admission left.
-- Use the existing one-time retirement path for the original, frozen
-- channel only. A deleted and re-created channel cannot inherit it.
INSERT OR IGNORE INTO pending_old_deletions(creation,room,generation)
    SELECT h.creation,c.room_id,g.generation
    FROM channels c JOIN authority_heads h ON h.channel=c.id
    JOIN pending_room_kinds k ON k.creation=h.creation AND k.room=c.room_id
    JOIN room_generations g ON g.room=c.room_id
    WHERE g.phase='awaiting' AND g.generation=1
      AND NOT EXISTS (SELECT 1 FROM public_heads WHERE room=c.room_id)
      AND EXISTS (
          SELECT 1 FROM room_dues d WHERE d.room=c.room_id
          AND CASE WHEN json_valid(d.due) THEN json_type(d.due,'$.left')='object' END
      );
