-- Reports across servers. A reporter says whether the staff here may
-- pass a report on to the staff of another server, and whether their
-- address may go with it. `hub` is the domain of the server that hosts
-- the conversation it happened in, if that is another. `forwarded_by`
-- is the domain of the server that passed a report on to this one
-- (`from_address` is then empty unless the reporter chose to be named),
-- and `passed_to` the domain this server passed it on to.
ALTER TABLE reports ADD COLUMN forward INTEGER NOT NULL DEFAULT 0;
ALTER TABLE reports ADD COLUMN forward_with_name INTEGER NOT NULL DEFAULT 0;
ALTER TABLE reports ADD COLUMN hub TEXT;
ALTER TABLE reports ADD COLUMN forwarded_by TEXT;
ALTER TABLE reports ADD COLUMN passed_to TEXT;
