-- Member projections outlive the room. A notice contains no report,
-- staff explanation, title, room secret or account disciplinary details.
CREATE TABLE member_notices (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    notice BLOB NOT NULL UNIQUE,
    creation BLOB NOT NULL,
    revision INTEGER NOT NULL,
    lifetime BLOB NOT NULL,
    identity BLOB NOT NULL,
    address TEXT NOT NULL,
    home TEXT NOT NULL,
    local INTEGER NOT NULL,
    body BLOB NOT NULL,
    expires INTEGER,
    UNIQUE(creation,revision,lifetime,home)
);
CREATE INDEX notice_queue ON member_notices(lifetime,local,sequence);
CREATE INDEX notice_end ON member_notices(expires) WHERE expires IS NOT NULL;
CREATE TRIGGER forget_notices AFTER DELETE ON account_lifetimes BEGIN
    DELETE FROM member_notices WHERE lifetime=OLD.incarnation AND local;
END;

-- The right to inspect a notice is tied to the signed place and its
-- supporting evidence. Never recover an account place from last_open.
CREATE TABLE account_places (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    lifetime BLOB NOT NULL,
    identity BLOB NOT NULL,
    place BLOB NOT NULL,
    evidence BLOB NOT NULL,
    guest_until INTEGER,
    revision INTEGER NOT NULL,
    PRIMARY KEY(channel,address)
);
CREATE TABLE channel_designations (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    registration BLOB NOT NULL REFERENCES channel_owners(registration) ON DELETE CASCADE,
    offer BLOB PRIMARY KEY NOT NULL,
    candidate BLOB NOT NULL,
    grant_record BLOB NOT NULL,
    acceptance BLOB,
    expires INTEGER
);
CREATE UNIQUE INDEX one_designation ON channel_designations(registration)
    WHERE acceptance IS NOT NULL;

-- Sender and receiver keep exact operation identities independently.
-- A receipt survives the account cascade. Successful delivery discards
-- the body. A missing answer or a conflict keeps the work outstanding.
CREATE TABLE control_outbox (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT NOT NULL,
    delivery BLOB NOT NULL,
    request BLOB NOT NULL UNIQUE,
    header BLOB NOT NULL,
    body BLOB NOT NULL,
    expires INTEGER,
    UNIQUE(destination,delivery)
);
CREATE INDEX pending_delivery ON control_outbox(destination,sequence);
CREATE TABLE control_receipts (
    direction TEXT NOT NULL CHECK(direction IN ('sent','received')),
    peer TEXT NOT NULL,
    delivery BLOB NOT NULL,
    request BLOB NOT NULL,
    receipt BLOB NOT NULL,
    recorded INTEGER NOT NULL,
    PRIMARY KEY(direction,peer,delivery)
);
CREATE TABLE control_history (
    host TEXT NOT NULL,
    generation INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    public_key BLOB NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_to INTEGER NOT NULL,
    PRIMARY KEY(host,generation),
    UNIQUE(host,key_id)
);
CREATE TABLE control_audit (
    action INTEGER PRIMARY KEY REFERENCES admin_actions(id) ON DELETE CASCADE,
    basis TEXT NOT NULL CHECK(basis IN ('case','public','standing')),
    reason TEXT NOT NULL,
    revision INTEGER NOT NULL,
    result TEXT NOT NULL
);
