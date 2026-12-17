-- The last authenticated event orders later actions. Each active
-- restriction keeps its own signature through release or signed expiry.
CREATE TABLE signed_standing (
    lifetime BLOB NOT NULL,
    sequence INTEGER NOT NULL,
    event BLOB NOT NULL UNIQUE,
    identity BLOB NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_generations(key_id),
    issued INTEGER NOT NULL,
    signed BLOB NOT NULL,
    PRIMARY KEY(lifetime, sequence)
);
CREATE INDEX standing_history ON signed_standing(issued);
