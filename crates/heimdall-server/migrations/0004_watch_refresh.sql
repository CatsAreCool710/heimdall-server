-- When each push watch was last set. A watch nobody sets again for 30 days
-- is dropped (Db::sweep), so watches left behind by a lost phone or an
-- abuser do not pile up, nor push for ever. Watches from before this start
-- their 30 days now.
ALTER TABLE room_watches ADD COLUMN refreshed_at INTEGER NOT NULL DEFAULT 0;
UPDATE room_watches SET refreshed_at = unixepoch();
