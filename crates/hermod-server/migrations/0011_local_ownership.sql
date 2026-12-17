-- Keep only the channel host's own assignments. An incomplete local
-- holding is retained until that channel has a verified disposition.
DROP TRIGGER local_release;
DROP TRIGGER identity_replaced;
DROP TRIGGER local_authority_revision;
DROP TRIGGER fenced_grant;
DROP TRIGGER assignment_added;
DROP TRIGGER assignment_changed;
DROP TRIGGER assignment_ended;
DROP TABLE home_assignments;
DROP TABLE unreconciled_hosts;
ALTER TABLE account_lifetimes DROP COLUMN historical;
ALTER TABLE channel_owners RENAME COLUMN registration TO holding;
ALTER TABLE channel_designations RENAME COLUMN registration TO holding;

-- Re-evaluate the current signed head on upgrade. Retire only assignments
-- that were outside the host's jurisdiction. Never invent a local owner.
DELETE FROM channel_owners WHERE EXISTS (
    SELECT 1 FROM authority_heads h WHERE h.channel=channel_owners.channel
    AND h.host IS NOT NULL AND substr(address,instr(address,'@')+1)!=h.host
);
UPDATE authority_heads SET status='pending';

CREATE TRIGGER fenced_grant BEFORE INSERT ON channel_owners
WHEN EXISTS(SELECT 1 FROM account_lifetimes WHERE incarnation=NEW.incarnation AND fenced) BEGIN
    SELECT RAISE(ABORT,'Account settlement in progress');
END;
CREATE TRIGGER assignment_added AFTER INSERT ON channel_owners BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation=NEW.incarnation;
END;
CREATE TRIGGER assignment_ended AFTER DELETE ON channel_owners BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation=OLD.incarnation;
END;
CREATE TRIGGER identity_replaced AFTER UPDATE OF identity ON users
WHEN OLD.identity IS NOT NULL AND NEW.identity IS NOT OLD.identity BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE account=NEW.id;
    UPDATE channel_owners SET active=0
        WHERE incarnation=(SELECT incarnation FROM account_lifetimes WHERE account=NEW.id);
END;
CREATE TRIGGER local_authority_revision AFTER UPDATE OF revision ON channel_controls
WHEN NEW.revision!=OLD.revision BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation IN
        (SELECT incarnation FROM channel_owners WHERE channel=NEW.channel);
END;
CREATE TRIGGER unresolved_owner BEFORE DELETE ON account_lifetimes
WHEN EXISTS(SELECT 1 FROM channel_owners WHERE incarnation=OLD.incarnation) BEGIN
    SELECT RAISE(ABORT,'Account settlement is incomplete');
END;
