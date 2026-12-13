-- The asker's token for a request to join, as it is written
-- (heimdall_proto::RequestToken): shown to the channel's admins with
-- the request, for their devices to put into the answer.
ALTER TABLE join_requests ADD COLUMN token TEXT;
