-- An account that is local to this server: other servers get the answer
-- for an account that does not exist when they ask about it or leave it
-- a note, and it reaches no other server. `local_locked` says the
-- server's admins set it, so the person cannot change it themself.
ALTER TABLE users ADD COLUMN local_only INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN local_locked INTEGER NOT NULL DEFAULT 0;
