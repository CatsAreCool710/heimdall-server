-- Owners: admins who may also restart the server, set its longest turn
-- and sign-up mode, and choose its admins. The server's admins so far
-- become its owners, so no server is left without one.
ALTER TABLE users ADD COLUMN owner INTEGER NOT NULL DEFAULT 0;
UPDATE users SET owner = 1 WHERE admin = 1;
