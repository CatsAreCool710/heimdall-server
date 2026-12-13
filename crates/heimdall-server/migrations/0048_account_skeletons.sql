-- What each account's name looks like: its skeleton, by the confusable
-- characters of Unicode Technical Standard #39, as migration 0036 keeps
-- it for channel names. A new account gets no name whose skeleton an
-- account has. The server fills these in for the accounts it has as it
-- starts, since the skeleton is worked out in the program. Accounts
-- that look alike and were both there before this are both kept, so
-- the index is not a unique one.
ALTER TABLE users ADD COLUMN skeleton TEXT;
CREATE INDEX users_skeleton ON users (skeleton) WHERE skeleton IS NOT NULL;
