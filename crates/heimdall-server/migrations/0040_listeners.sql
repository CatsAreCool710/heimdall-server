-- Listen-only tickets: a join ticket can make whoever joins with it a
-- Listener, who hears and reads and does not talk or write.
ALTER TABLE join_tickets ADD COLUMN listener INTEGER NOT NULL DEFAULT 0;

-- The member joined with a listen-only ticket, and neither the
-- channel's rules nor its admins have said otherwise since.
ALTER TABLE channel_members ADD COLUMN listener INTEGER NOT NULL DEFAULT 0;
