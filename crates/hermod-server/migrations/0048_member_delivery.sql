-- The original notice is also the durable staging record. Delivery
-- retries reference it until signed receipt or terminal expiration.
ALTER TABLE control_outbox ADD COLUMN notice_sequence INTEGER
    REFERENCES member_notices(sequence) ON DELETE CASCADE;
CREATE UNIQUE INDEX sent_notice ON control_outbox(notice_sequence)
    WHERE notice_sequence IS NOT NULL;
CREATE INDEX outgoing_notice ON member_notices(home,sequence) WHERE NOT local;
-- A queued change may acquire a deadline when its channel ends.
CREATE TRIGGER notice_deadline AFTER UPDATE OF expires ON member_notices
WHEN NOT NEW.local BEGIN
    UPDATE control_outbox SET expires=NEW.expires WHERE notice_sequence=NEW.sequence;
END;
ALTER TABLE member_notices ADD COLUMN source_host TEXT;
CREATE INDEX incoming_notices ON member_notices(lifetime,source_host) WHERE source_host IS NOT NULL;
