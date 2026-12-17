-- Keep proof only for the current occupant. The replay log is bounded
-- separately. The public tree and staff interfaces never carry the note.
ALTER TABLE group_admissions ADD COLUMN join_proof BLOB;

-- Keep the admission that authenticated a refusal even if the observer
-- leaves before the reported device. This follows the cause's lifetime.
ALTER TABLE removal_causes ADD COLUMN witness BLOB;
