-- Preserve the signed staff list that authorized a kick or a ban.
-- It follows the source into the pending batch and bounded replay.
ALTER TABLE removal_causes ADD COLUMN roster BLOB;
ALTER TABLE group_batches ADD COLUMN announcement BLOB;
