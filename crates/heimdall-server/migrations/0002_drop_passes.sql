-- One connection per device, logged in: the blind passes that let an
-- anonymous room connection in are gone.
DROP TABLE spent_passes;
DROP TABLE pass_counts;
DELETE FROM settings WHERE key = 'pass_master';
