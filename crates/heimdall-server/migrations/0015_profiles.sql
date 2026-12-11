-- Each account's profile (its display name and status message), sealed
-- with a profile key only its devices, contacts and fellow members hold,
-- and signed inside the seal: kept as it came and handed out with the
-- account's directory entry. The server cannot open it.
ALTER TABLE users ADD COLUMN profile BLOB;
