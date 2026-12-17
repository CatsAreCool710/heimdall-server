-- A pending room identifies only its creator. Activation records the
-- other lifetime and both signatures together. Discard the pair with
-- the public head, including when the final account has no current leaf.
CREATE TABLE contact_rooms (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    inviter BLOB NOT NULL,
    creator BLOB NOT NULL,
    recipient BLOB,
    confirmation BLOB,
    signer TEXT,
    CHECK ((recipient IS NULL) = (confirmation IS NULL)),
    CHECK ((signer IS NULL) = (confirmation IS NULL)),
    CHECK (inviter != recipient)
);
CREATE INDEX contact_creator ON contact_rooms(inviter);
CREATE INDEX contact_recipient ON contact_rooms(recipient) WHERE recipient IS NOT NULL;
