-- Look up the historical server key that signed a linked renewal.
ALTER TABLE private_continuations ADD COLUMN renewal_signer TEXT REFERENCES signing_generations(key_id);
