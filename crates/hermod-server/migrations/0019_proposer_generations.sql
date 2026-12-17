-- Only the live log writer can append a key transition. The CLI
-- requests a change of one exact generation through this row.
CREATE TABLE proposer_generations (
    generation INTEGER PRIMARY KEY NOT NULL,
    entry BLOB NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0,1)),
    request TEXT CHECK (request IN ('retire','revoke')),
    CHECK (request IS NULL OR active=1)
);
CREATE UNIQUE INDEX one_active_proposer ON proposer_generations(active) WHERE active=1;
