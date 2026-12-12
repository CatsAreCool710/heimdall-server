-- A channel the server's staff suspended: nobody opens its room until
-- they lift that. `suspended_at` is when, or 0. It is kept with the
-- channel, so it stays when the channel's key changes, and nothing of
-- the channel is deleted.
ALTER TABLE channels ADD COLUMN suspended_at INTEGER NOT NULL DEFAULT 0;
