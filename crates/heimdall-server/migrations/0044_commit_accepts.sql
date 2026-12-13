-- What the account whose device made a commit signed to join the
-- channel with a ticket, as JSON (heimdall_proto::JoinAccept), if it
-- joined with one: handed on with the commit, so the members' devices
-- can check the ticket of a device that comes into the encrypted
-- group.
ALTER TABLE room_commits ADD COLUMN accept TEXT;
