-- One checklist per account, shared by its freshly authenticated
-- sessions. Keep only completed holdings. Read active ones from the
-- same verified home index that blocks account erasure.
CREATE TABLE deletion_plans (
    account INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    plan BLOB UNIQUE NOT NULL CHECK(length(plan)=16),
    nonce BLOB NOT NULL DEFAULT (randomblob(16)),
    touched INTEGER NOT NULL
);
CREATE TABLE deletion_steps (
    plan BLOB NOT NULL REFERENCES deletion_plans(plan) ON DELETE CASCADE,
    holding BLOB NOT NULL,
    creation BLOB NOT NULL,
    origin BLOB NOT NULL,
    revision INTEGER NOT NULL,
    public_name TEXT,
    receipt BLOB NOT NULL,
    PRIMARY KEY(plan,holding)
);

-- Outside the user cascade. No principal, address, channel or token.
CREATE TABLE deletion_results (
    lookup BLOB PRIMARY KEY NOT NULL CHECK(length(lookup)=32),
    request BLOB NOT NULL CHECK(length(request)=16),
    receipt BLOB NOT NULL CHECK(length(receipt)=16),
    expires INTEGER NOT NULL
);
CREATE INDEX deletion_expiry ON deletion_results(expires);
