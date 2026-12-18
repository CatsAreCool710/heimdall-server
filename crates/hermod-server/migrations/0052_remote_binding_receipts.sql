-- An in-flight first login can finish after the corresponding home
-- event. Keep the minimum rejection information on the receipt itself.
-- A null version with a binding means a terminal event.
ALTER TABLE control_receipts ADD COLUMN binding BLOB CHECK(length(binding)=32);
ALTER TABLE control_receipts ADD COLUMN list_version INTEGER;
ALTER TABLE control_receipts ADD COLUMN list_digest BLOB CHECK(length(list_digest)=32);
CREATE INDEX receipt_binding ON control_receipts(peer,binding,list_version)
    WHERE direction='received' AND binding IS NOT NULL;
