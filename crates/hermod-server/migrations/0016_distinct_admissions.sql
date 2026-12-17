-- An adopted group can contain several authenticated leaves of one
-- certified device. OpenMLS validates each signer against the tree.
-- The live join validator forbids any new duplicate.
CREATE TABLE occupied_leaves (
    room TEXT NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    leaf INTEGER NOT NULL,
    address TEXT NOT NULL,
    lifetime BLOB NOT NULL,
    device TEXT NOT NULL,
    admission BLOB NOT NULL,
    idle_since INTEGER NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(room,leaf)
);
INSERT INTO occupied_leaves(room,leaf,address,lifetime,device,admission,idle_since,confirmed)
    SELECT room,leaf,address,lifetime,device,admission,idle_since,confirmed FROM group_admissions;
DROP TABLE group_admissions;
ALTER TABLE occupied_leaves RENAME TO group_admissions;
CREATE INDEX affected_accounts ON group_admissions(address,lifetime);
CREATE INDEX occupied_devices ON group_admissions(room,lifetime,device);
