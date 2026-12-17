-- These nonces survive changes of room, reach and login, but never reuse
-- a deleted name's authority. The user row is only a local foreign key.
CREATE TABLE account_lifetimes (
    account INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    incarnation BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    revision INTEGER NOT NULL DEFAULT 1,
    standing_sequence INTEGER NOT NULL DEFAULT 0,
    fenced INTEGER NOT NULL DEFAULT 0,
    historical INTEGER NOT NULL DEFAULT 0
);
INSERT INTO account_lifetimes(account,historical) SELECT id,1 FROM users;
CREATE TRIGGER new_lifetime AFTER INSERT ON users BEGIN
    INSERT INTO account_lifetimes(account) VALUES(NEW.id);
END;
-- At cutover a host must account for its outstanding holdings. Keep
-- uncertainty even if a stale peer is removed from the discovery cache.
CREATE TABLE unreconciled_hosts (host TEXT PRIMARY KEY NOT NULL);
INSERT INTO unreconciled_hosts SELECT domain FROM federation_peers;

CREATE TABLE authority_heads (
    channel INTEGER PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    creation BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    host TEXT,
    origin BLOB,
    roster BLOB,
    policy BLOB,
    transition BLOB,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','unknown','verified','unsigned'))
);
INSERT INTO authority_heads(channel) SELECT id FROM channels;
CREATE TRIGGER new_authority AFTER INSERT ON channels BEGIN
    INSERT INTO authority_heads(channel) VALUES(NEW.id);
END;
CREATE TRIGGER check_authority AFTER UPDATE OF state,room_id ON channels
WHEN NEW.state IS NOT OLD.state OR NEW.room_id!=OLD.room_id BEGIN
    UPDATE authority_heads SET status='pending' WHERE channel=NEW.id;
END;

-- An unresolved owner still prevents disposal. Retain the registration
-- for an uninterrupted assignment across ordinary changes of policy.
CREATE TABLE channel_owners (
    channel INTEGER NOT NULL REFERENCES authority_heads(channel) ON DELETE CASCADE,
    address TEXT NOT NULL,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    incarnation BLOB,
    registration BLOB UNIQUE NOT NULL DEFAULT (randomblob(16)),
    active INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(channel,address)
);
CREATE INDEX holdings_by_address ON channel_owners(address);
CREATE INDEX holdings_by_lifetime ON channel_owners(incarnation);
CREATE TABLE home_assignments (
    registration BLOB PRIMARY KEY NOT NULL,
    incarnation BLOB NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE RESTRICT,
    identity BLOB NOT NULL,
    host TEXT NOT NULL,
    revision INTEGER NOT NULL,
    phase TEXT NOT NULL CHECK(phase IN ('pending','active','disputed')),
    reservation BLOB,
    expires INTEGER
);
CREATE INDEX home_by_owner ON home_assignments(incarnation);
CREATE TRIGGER fenced_grant BEFORE INSERT ON home_assignments
WHEN EXISTS(SELECT 1 FROM account_lifetimes WHERE incarnation=NEW.incarnation AND fenced) BEGIN
    SELECT RAISE(ABORT,'Account settlement in progress');
END;
CREATE TRIGGER assignment_added AFTER INSERT ON home_assignments BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation=NEW.incarnation;
END;
CREATE TRIGGER assignment_changed AFTER UPDATE ON home_assignments
WHEN NEW.phase!=OLD.phase OR NEW.revision!=OLD.revision BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation=NEW.incarnation;
END;
CREATE TRIGGER assignment_ended AFTER DELETE ON home_assignments BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation=OLD.incarnation;
END;
CREATE TRIGGER local_release AFTER DELETE ON channel_owners BEGIN
    DELETE FROM home_assignments WHERE registration=OLD.registration AND incarnation=OLD.incarnation;
END;
CREATE TRIGGER identity_replaced AFTER UPDATE OF identity ON users
WHEN OLD.identity IS NOT NULL AND NEW.identity IS NOT OLD.identity BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE account=NEW.id;
    UPDATE home_assignments SET phase='disputed'
        WHERE incarnation=(SELECT incarnation FROM account_lifetimes WHERE account=NEW.id);
    UPDATE channel_owners SET active=0
        WHERE incarnation=(SELECT incarnation FROM account_lifetimes WHERE account=NEW.id);
END;
CREATE TRIGGER local_authority_revision AFTER UPDATE OF revision ON channel_controls BEGIN
    UPDATE home_assignments SET revision=NEW.revision WHERE registration IN
        (SELECT registration FROM channel_owners WHERE channel=NEW.channel);
END;
