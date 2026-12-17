-- Resolve observations against the retained public signing period, even
-- when a paused room outlives the corresponding secret key.
ALTER TABLE removal_causes ADD COLUMN idle_signer TEXT REFERENCES signing_generations(key_id);
