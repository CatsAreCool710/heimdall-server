-- Accounts on other servers that this server's operator cut off with
-- `heimdall-server federation block-account`: their notes to this
-- server's people are dropped, and they open no conversation this server
-- hosts. `address` is in the form addresses are compared in.
CREATE TABLE federation_blocked_accounts (
    address TEXT PRIMARY KEY,
    at      INTEGER NOT NULL
) WITHOUT ROWID;
