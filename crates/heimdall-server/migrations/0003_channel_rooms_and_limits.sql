-- Each channel's room id, so opening a room finds its channel by an index
-- instead of working out every channel's room. It is a hash of the name
-- and domain, made in Rust: the server fills it in for older channels when
-- it starts (Db::fill_channel_rooms).
ALTER TABLE channels ADD COLUMN room_id TEXT;
CREATE INDEX channels_by_room ON channels(room_id);

-- How much each account has made, to cap it: counts only, never which
-- channels or rooms, so nothing says who created what.
ALTER TABLE users ADD COLUMN channels_made INTEGER NOT NULL DEFAULT 0;
-- Rooms made on day `rooms_day` (days since 1970, UTC).
ALTER TABLE users ADD COLUMN rooms_day INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN rooms_today INTEGER NOT NULL DEFAULT 0;
