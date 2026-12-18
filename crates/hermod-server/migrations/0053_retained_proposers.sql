-- The immutable installation record is the exact value in public_heads.
-- Keep one public binding per retained signer. No copy of its secret.
CREATE INDEX installed_proposer ON public_heads(proposer);
CREATE TABLE retained_proposers (
    generation INTEGER PRIMARY KEY REFERENCES proposer_generations(generation),
    installed BLOB NOT NULL UNIQUE,
    -- The log writer consumes a requested revocation or publishes the
    -- final status after the last context released the signer.
    terminal TEXT CHECK (terminal IN ('revoke','revoked','retired'))
);
CREATE INDEX pending_proposer_status ON retained_proposers(terminal)
    WHERE terminal IS NOT NULL;
