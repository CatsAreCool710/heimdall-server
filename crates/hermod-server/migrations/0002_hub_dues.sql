-- Dues about this server's accounts (a new device list, an account
-- closed) for a hub no link was up to when they were raised: sent when
-- one is, oldest first.
CREATE TABLE hub_dues (
    id  INTEGER PRIMARY KEY,
    hub TEXT NOT NULL,
    due TEXT NOT NULL,
    at  INTEGER NOT NULL
);
CREATE INDEX hub_dues_by_hub ON hub_dues(hub, id);
