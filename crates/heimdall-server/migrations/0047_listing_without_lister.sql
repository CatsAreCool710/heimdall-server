-- Who put an invite-only channel on the public list, and when, was
-- written down and never read: the channel's owners are on its signed
-- staff list, and the server needs no more than that. Both go.
ALTER TABLE channel_listings DROP COLUMN listed_by;
ALTER TABLE channel_listings DROP COLUMN listed_at;
