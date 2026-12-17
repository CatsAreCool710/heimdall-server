-- The original issuer and roster follow the pass on a private move.
ALTER TABLE channel_members ADD COLUMN guest_origin BLOB;

-- The signed link and the checked pass live exactly as long as the
-- occupied admission. A missing link is a hold, never a removal.
ALTER TABLE group_admissions ADD COLUMN guest_proof BLOB;
ALTER TABLE group_admissions ADD COLUMN guest_wait INTEGER NOT NULL DEFAULT 0;
