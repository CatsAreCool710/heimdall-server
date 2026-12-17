-- Independent of reload counters and MLS proposer generations. Only
-- public verification facts survive expiry of the signing secret.
CREATE TABLE signing_generations (
    generation INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_to INTEGER NOT NULL,
    revoked_at INTEGER
);
INSERT INTO signing_generations(key_id,public_key,valid_from,valid_to,revoked_at)
    SELECT id,public,created_at,expires_at,revoked_at FROM federation_keys
    ORDER BY created_at,rowid;
CREATE TRIGGER record_signing_generation AFTER INSERT ON federation_keys BEGIN
    INSERT INTO signing_generations(key_id,public_key,valid_from,valid_to,revoked_at)
        VALUES(NEW.id,NEW.public,NEW.created_at,NEW.expires_at,NEW.revoked_at);
END;
CREATE TRIGGER shorten_signing_generation AFTER UPDATE OF expires_at,revoked_at ON federation_keys BEGIN
    UPDATE signing_generations SET valid_to=MIN(valid_to,NEW.expires_at),
        revoked_at=COALESCE(revoked_at,NEW.revoked_at) WHERE key_id=NEW.id;
END;
