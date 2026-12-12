-- The highest delivery this server has handed to each server that
-- follows rooms here. A follower takes no delivery numbered at or below
-- one it has. When a follower says it has deliveries up to a number,
-- only what was handed to it up to there arrived; what waits under such
-- a number and was never handed to it is numbered anew, not deleted.
CREATE TABLE federation_sent (
    domain TEXT PRIMARY KEY,
    sent   INTEGER NOT NULL
) WITHOUT ROWID;
