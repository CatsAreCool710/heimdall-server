-- Moves on whenever an account's logins must all end: its password
-- changes, it logs out everywhere, or it is disabled. Running connections
-- remember the value they logged in with, and the server ends those whose
-- account has moved on, even when the change came from the command line
-- while the server was running.
ALTER TABLE users ADD COLUMN auth_generation INTEGER NOT NULL DEFAULT 0;
