-- Accounts marked as bots: programs such as bridges and voice models.
-- An account asks, saying what the bot does (bot_about, at bot_asked),
-- and an admin approves it (bot = 1) or turns it down.
ALTER TABLE users ADD COLUMN bot INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN bot_about TEXT;
ALTER TABLE users ADD COLUMN bot_asked INTEGER;
