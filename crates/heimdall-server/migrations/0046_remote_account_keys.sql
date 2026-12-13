-- The accounts of other servers that the staff keep out of public
-- channels (`restricted_remote`) or out of one channel
-- (`channel_removals_remote`) were kept by their address in lower case.
-- They are kept and looked up by the form addresses are compared in
-- (heimdall_proto::account_key): the name as account names are
-- compared, the domain in lower case. For a name with a wide or a
-- composed letter the two differ, and such a row was no longer found.
-- SQL cannot work that form out, so this only notes that the rows are
-- to be rewritten: the server does it once, right after its migrations
-- (Db::migrate), and takes the note away.
CREATE TABLE rewrites_due (
    what TEXT PRIMARY KEY
) WITHOUT ROWID;
INSERT INTO rewrites_due (what) VALUES ('remote_account_keys');
