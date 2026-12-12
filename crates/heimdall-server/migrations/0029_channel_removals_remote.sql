-- Accounts of other servers that this server's staff keep out of a
-- channel it hosts, beside `channel_removals` for its own accounts.
-- `address` is the account's full address, in lower case.
CREATE TABLE channel_removals_remote (
    room    TEXT NOT NULL,
    address TEXT NOT NULL,
    at      INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (room, address)
) WITHOUT ROWID;
