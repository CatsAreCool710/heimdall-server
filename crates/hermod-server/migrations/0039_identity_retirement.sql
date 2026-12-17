-- A live login must never reuse a retired key, even after replay expires.
CREATE TABLE spent_identities (
    lifetime BLOB NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    operation BLOB NOT NULL CHECK(length(operation)=16),
    PRIMARY KEY(lifetime,fingerprint),
    UNIQUE(lifetime,operation)
);

-- The signed event is the receipt, removal proof and standing transition.
-- It survives the login for occupied leaves and outstanding adoptions.
CREATE TABLE identity_retirements (
    lifetime BLOB NOT NULL,
    address TEXT NOT NULL,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    historical INTEGER NOT NULL,
    consent BLOB NOT NULL CHECK(length(consent)=32),
    event BLOB UNIQUE NOT NULL REFERENCES signed_standing(event) ON DELETE CASCADE,
    PRIMARY KEY(lifetime,identity)
);
CREATE UNIQUE INDEX retired_at_cutover ON identity_retirements(address,identity) WHERE historical;
