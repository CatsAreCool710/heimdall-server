-- Migration 0035 made every channel that existed a channel on this
-- server only, and left the list of the servers that followed its room.
-- A server on that list went on being sent what the channel kept,
-- sealed, for up to 30 days. Nothing of a channel on this server only
-- goes to another server: the servers that followed one follow it no
-- more, and what waited for them of it is dropped.
DELETE FROM federation_outbox
 WHERE room IN (SELECT room_id FROM channels WHERE local != 0)
    OR room IN (SELECT room FROM moved_rooms WHERE local != 0);
DELETE FROM room_followers
 WHERE room IN (SELECT room_id FROM channels WHERE local != 0)
    OR room IN (SELECT room FROM moved_rooms WHERE local != 0);
