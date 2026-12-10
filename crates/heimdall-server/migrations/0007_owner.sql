-- Stored items no longer say which account sent them, which linked
-- people to rooms for as long as history was kept. Instead each carries the
-- SHA-256 of a token only the sender's device can make, which deletes it.
ALTER TABLE room_items DROP COLUMN poster;
ALTER TABLE room_items ADD COLUMN owner BLOB;
