-- OAuth 2: apps that log in for people, Mastodon style.

-- Registered apps. Public apps (no secret) must use PKCE; all do.
CREATE TABLE oauth_clients (
    id            INTEGER PRIMARY KEY,
    client_id     TEXT NOT NULL UNIQUE,
    secret_hash   BLOB,
    name          TEXT NOT NULL,
    website       TEXT NOT NULL DEFAULT '',
    -- One redirect URI per line.
    redirect_uris TEXT NOT NULL,
    scopes        TEXT NOT NULL,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch())
);
-- Authorization codes waiting to be traded for a token: single use, short.
CREATE TABLE oauth_codes (
    hash       BLOB PRIMARY KEY,
    -- The grant (owner, client, scopes, redirect URI, PKCE) as JSON.
    grant_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
-- Which app a token was given to, and what it may do. First-party
-- device tokens have every scope and no app.
ALTER TABLE tokens ADD COLUMN client_id INTEGER REFERENCES oauth_clients(id) ON DELETE CASCADE;
ALTER TABLE tokens ADD COLUMN scopes TEXT NOT NULL DEFAULT 'read talk admin';
