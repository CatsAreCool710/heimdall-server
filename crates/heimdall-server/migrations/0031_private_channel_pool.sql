-- An account's own number of invite-only channels it may have made and
-- still have, where an admin gave it one. NULL follows the server's
-- number (`[channels] private_per_account`); 0 is no limit.
ALTER TABLE users ADD COLUMN private_channels_most INTEGER;
