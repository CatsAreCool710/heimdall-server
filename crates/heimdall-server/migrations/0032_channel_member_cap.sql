-- A channel's own number of members it may have, where an admin gave it
-- one. NULL follows the server's number for its kind (`[channels]
-- private_members` or `public_members`); 0 is no limit.
ALTER TABLE channels ADD COLUMN members_most INTEGER;
