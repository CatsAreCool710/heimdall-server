-- Only an active local holding can stage a signed key continuation.
-- Loss of the assignment also erases an abandoned upload.
CREATE TABLE identity_staging (
    holding BLOB PRIMARY KEY NOT NULL REFERENCES channel_owners(holding) ON DELETE CASCADE,
    consent BLOB NOT NULL CHECK(length(consent)=32),
    device TEXT NOT NULL,
    continuation BLOB NOT NULL,
    expires INTEGER NOT NULL
);
CREATE INDEX identity_staging_expiry ON identity_staging(expires);
CREATE TRIGGER drop_staged_identity AFTER UPDATE ON channel_owners
WHEN NEW.active=0 OR NEW.identity!=OLD.identity OR NEW.incarnation IS NOT OLD.incarnation
BEGIN
    DELETE FROM identity_staging WHERE holding=OLD.holding;
END;
