-- A terminal statement survives its login, including for a waiting
-- group whose verified tree arrives only after the user row is gone.
CREATE TABLE closed_lifetimes (
    lifetime BLOB PRIMARY KEY NOT NULL,
    address TEXT NOT NULL,
    identity BLOB NOT NULL,
    historical INTEGER NOT NULL,
    local INTEGER NOT NULL,
    final_list BLOB,
    signed BLOB NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_generations(key_id),
    issued INTEGER NOT NULL
);
CREATE UNIQUE INDEX closed_at_cutover ON closed_lifetimes(address,identity) WHERE historical;

-- Only a lifetime present when old groups were frozen can identify an
-- old admission. New registrations never enter this set.
CREATE TABLE adoption_lifetimes (
    lifetime BLOB PRIMARY KEY NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE
);
INSERT INTO adoption_lifetimes SELECT incarnation FROM account_lifetimes
    WHERE EXISTS(SELECT 1 FROM room_generations WHERE phase='awaiting');
