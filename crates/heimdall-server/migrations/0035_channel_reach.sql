-- A channel lives on this server only unless it was opened to other
-- servers: other servers are told nothing of it, and their accounts
-- cannot join it. Channels made before this are local too, and stay in
-- the rooms they have; an owner opens one to other servers from an app,
-- which moves it to a new room.
ALTER TABLE channels ADD COLUMN local INTEGER NOT NULL DEFAULT 1;

-- A room a channel moved away from while it lived on this server only
-- stays closed to other servers' accounts, who were never in it.
ALTER TABLE moved_rooms ADD COLUMN local INTEGER NOT NULL DEFAULT 1;
