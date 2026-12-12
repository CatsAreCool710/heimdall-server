-- A report that this server passed on to another and that its reporter
-- then took back: 1 until the other server was told to withdraw its
-- copy, 0 otherwise.
ALTER TABLE reports ADD COLUMN withdraw_owed INTEGER NOT NULL DEFAULT 0;
