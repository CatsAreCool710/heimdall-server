-- Only the forwarding service can see these references. Reserve one
-- external case when the reporter consents. Remember its exact delivery
-- so later withdrawals do not rely on the staff-visible report number.
CREATE TABLE case_forwarding (
    report TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    binding BLOB CHECK(length(binding)=16),
    delivery BLOB CHECK(length(delivery)=16),
    UNIQUE(destination,external_case)
);
ALTER TABLE control_outbox ADD COLUMN case_report TEXT REFERENCES reports(id) ON DELETE CASCADE;
ALTER TABLE control_outbox ADD COLUMN withdrawal INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX case_pending ON control_outbox(case_report) WHERE case_report IS NOT NULL;

-- Survives deletion of the source. The signed request is generated
-- once and its receipt or expiration removes the cancellation.
CREATE TABLE case_cancellations (
    destination TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    delivery BLOB NOT NULL CHECK(length(delivery)=16),
    sequence INTEGER UNIQUE REFERENCES control_outbox(sequence) ON DELETE CASCADE,
    expires INTEGER NOT NULL,
    PRIMARY KEY(destination,external_case)
);
CREATE TRIGGER case_withdrawn AFTER UPDATE OF state ON reports
WHEN NEW.state='withdrawn' AND OLD.state='open' AND NEW.about_kind='private_channel' BEGIN
    INSERT OR IGNORE INTO case_cancellations(destination,external_case,delivery,expires)
        SELECT destination,external_case,delivery,unixepoch()+30*86400
        FROM case_forwarding WHERE report=NEW.id AND delivery IS NOT NULL;
    UPDATE reports SET withdraw_owed=0 WHERE id=NEW.id;
    DELETE FROM control_outbox WHERE case_report=NEW.id;
    DELETE FROM case_forwarding WHERE report=NEW.id;
END;
CREATE TRIGGER forget_case_binding AFTER UPDATE OF state ON reports
WHEN NEW.state='resolved' AND NEW.about_kind='private_channel' BEGIN
    DELETE FROM control_outbox WHERE case_report=NEW.id;
    DELETE FROM case_forwarding WHERE report=NEW.id;
END;
CREATE TRIGGER case_erased BEFORE DELETE ON reports
WHEN OLD.state='open' AND OLD.about_kind='private_channel' BEGIN
    INSERT OR IGNORE INTO case_cancellations(destination,external_case,delivery,expires)
        SELECT destination,external_case,delivery,unixepoch()+30*86400
        FROM case_forwarding WHERE report=OLD.id AND delivery IS NOT NULL;
END;
