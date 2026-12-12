-- What the name of each public channel, and each name on the public
-- list, looks like: its skeleton, by the confusable characters of
-- Unicode Technical Standard #39. Two names with one skeleton can be
-- taken for each other, so the server takes only one of them. The
-- server fills these in for the names it has as it starts, since the
-- skeleton is worked out in the program. Names that look alike and
-- were both there before this are both kept.
ALTER TABLE channels ADD COLUMN skeleton TEXT;
ALTER TABLE channel_listings ADD COLUMN skeleton TEXT;
CREATE INDEX channels_skeleton ON channels (skeleton) WHERE skeleton IS NOT NULL;
CREATE INDEX channel_listings_skeleton ON channel_listings (skeleton) WHERE skeleton IS NOT NULL;
