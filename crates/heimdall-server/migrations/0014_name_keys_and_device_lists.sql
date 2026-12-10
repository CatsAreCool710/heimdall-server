-- Account names are compared by a key made in Rust (PRECIS, RFC 8265:
-- lower case, normalized), so two spellings of one name are one account
-- whatever the script. The server fills it in for older accounts when it
-- starts, as the database cannot work it out.
ALTER TABLE users ADD COLUMN name_key TEXT;
CREATE UNIQUE INDEX users_by_name_key ON users(name_key);

-- The account's own signed list of its devices (JSON, kept as it came):
-- its identity key signs it, with a version that only goes up. Members of
-- its conversations go by it, not by what the server says its devices are.
ALTER TABLE users ADD COLUMN device_list TEXT;
ALTER TABLE users ADD COLUMN device_list_version INTEGER NOT NULL DEFAULT 0;
